#include "v4l2_capture.h"

#include <fcntl.h>
#include <libcamera/formats.h>
#include <libcamera/geometry.h>
#include <linux/usbdevice_fs.h>
#include <linux/videodev2.h>
#include <poll.h>
#include <spdlog/spdlog.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <unistd.h>

#include <algorithm>
#include <cctype>
#include <cerrno>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <ctime>
#include <filesystem>
#include <fstream>
#include <sstream>
#include <string>
#include <thread>
#include <utility>

#include "auth_deadline.h"
#include "capture_loop.h"
#include "capture_policy.h"
#include "pixel_convert.h"

namespace biopass {

namespace {

constexpr uint32_t kBufferCount = 4;
// VIDEO_MAJOR in the kernel: /dev/video*, also v4l-subdev/vbi/radio (which
// QUERYCAP then rejects).
constexpr unsigned int kVideoMajor = 81;
// USB_DEVICE_MAJOR in the kernel: /dev/bus/usb/<bus>/<dev>.
constexpr unsigned int kUsbDeviceMajor = 189;
constexpr time_t kUsbResetCooldownSeconds = 30;
constexpr uint32_t kMaxEnumEntries = 256;
// Bounded retry budget for transient EBUSY (e.g. PipeWire/WirePlumber probing
// a hot-plugged camera or another process releasing the node).
constexpr int kBusyMaxAttempts = 4;
constexpr auto kBusyBackoff = std::chrono::milliseconds(100);

struct FourccMapping {
  uint32_t fourcc;
  libcamera::PixelFormat pixel_format;
};

// V4L2 names packed RGB by byte order, libcamera by little-endian word, so
// RGB24 (bytes R, G, B) is libcamera BGR888 and BGR24 is RGB888.
const std::vector<FourccMapping>& fourccMappings() {
  static const std::vector<FourccMapping> mappings = {
      {V4L2_PIX_FMT_YUYV, libcamera::formats::YUYV},
      {V4L2_PIX_FMT_MJPEG, libcamera::formats::MJPEG},
      {V4L2_PIX_FMT_GREY, libcamera::formats::R8},
      {V4L2_PIX_FMT_NV12, libcamera::formats::NV12},
      {V4L2_PIX_FMT_NV21, libcamera::formats::NV21},
      {V4L2_PIX_FMT_YUV420, libcamera::formats::YUV420},
      {V4L2_PIX_FMT_RGB24, libcamera::formats::BGR888},
      {V4L2_PIX_FMT_BGR24, libcamera::formats::RGB888},
  };
  return mappings;
}

std::string fourccToString(uint32_t fourcc) {
  std::string name;
  for (int shift = 0; shift < 32; shift += 8) {
    const char ch = static_cast<char>((fourcc >> shift) & 0xff);
    name.push_back(ch >= 0x20 && ch < 0x7f ? ch : '?');
  }
  return name;
}

std::string listFourccs(const std::vector<uint32_t>& fourccs) {
  std::ostringstream oss;
  for (size_t i = 0; i < fourccs.size(); ++i) {
    oss << (i > 0 ? ", " : "") << fourccToString(fourccs[i]);
  }
  return oss.str();
}

int xioctl(int fd, unsigned long request, void* arg) {
  int ret;
  do {
    ret = ioctl(fd, request, arg);
  } while (ret < 0 && errno == EINTR);
  return ret;
}

int xioctlRetryBusy(int fd, unsigned long request, void* arg) {
  for (int attempt = 0; attempt < kBusyMaxAttempts; ++attempt) {
    const int ret = xioctl(fd, request, arg);
    if (ret == 0 || errno != EBUSY || attempt + 1 >= kBusyMaxAttempts) {
      return ret;
    }
    std::this_thread::sleep_for(kBusyBackoff);
  }
  return -1;
}

// The helper runs as root and the path comes from user config, so only a
// V4L2 char device may be opened: opening some devices has side effects
// (e.g. /dev/watchdog arms the watchdog). The path is pinned with O_PATH
// (which never calls the driver), checked, then reopened through
// /proc/self/fd, so swapping a symlink in between cannot redirect the open.
int openDevice(const std::string& device_path) {
  for (int attempt = 0; attempt < kBusyMaxAttempts; ++attempt) {
    const int path_fd = ::open(device_path.c_str(), O_PATH | O_CLOEXEC);
    if (path_fd < 0) {
      spdlog::error("FaceAuth: Failed to open camera '{}': {}", device_path, std::strerror(errno));
      return -1;
    }
    struct stat path_info{};
    if (fstat(path_fd, &path_info) != 0 ||
        !isVideoCharDevice(path_info.st_mode, path_info.st_rdev)) {
      spdlog::error("FaceAuth: Camera path '{}' is not a V4L2 video device", device_path);
      ::close(path_fd);
      return -1;
    }

    const std::string pinned_path = "/proc/self/fd/" + std::to_string(path_fd);
    const int fd = ::open(pinned_path.c_str(), O_RDWR | O_NONBLOCK | O_CLOEXEC | O_NOCTTY);
    const int open_errno = errno;
    ::close(path_fd);
    if (fd < 0) {
      if (open_errno == EBUSY && attempt + 1 < kBusyMaxAttempts) {
        spdlog::debug("FaceAuth: Camera '{}' busy on open (attempt {}/{}), retrying", device_path,
                      attempt + 1, kBusyMaxAttempts);
        std::this_thread::sleep_for(kBusyBackoff);
        continue;
      }
      spdlog::error("FaceAuth: Failed to open camera '{}': {}", device_path,
                    std::strerror(open_errno));
      return -1;
    }
    struct stat fd_info{};
    if (fstat(fd, &fd_info) != 0 || !isVideoCharDevice(fd_info.st_mode, fd_info.st_rdev) ||
        fd_info.st_rdev != path_info.st_rdev) {
      spdlog::error("FaceAuth: Camera path '{}' changed while opening it; refusing", device_path);
      ::close(fd);
      return -1;
    }
    return fd;
  }
  return -1;
}

bool isStreamingCapture(int fd, const std::string& device_path) {
  v4l2_capability cap{};
  if (xioctl(fd, VIDIOC_QUERYCAP, &cap) < 0) {
    spdlog::error("FaceAuth: Failed to query camera '{}': {}", device_path, std::strerror(errno));
    return false;
  }
  const uint32_t caps =
      (cap.capabilities & V4L2_CAP_DEVICE_CAPS) ? cap.device_caps : cap.capabilities;
  if (!(caps & V4L2_CAP_VIDEO_CAPTURE) || !(caps & V4L2_CAP_STREAMING)) {
    spdlog::error("FaceAuth: Camera '{}' is not a V4L2 streaming capture device (caps 0x{:08x})",
                  device_path, caps);
    return false;
  }
  return true;
}

struct V4l2Format {
  uint32_t fourcc = 0;
  std::vector<libcamera::Size> sizes;
  // Set for a stepwise/continuous format (then `sizes` is empty).
  std::optional<libcamera::SizeRange> range;
};

std::vector<V4l2Format> enumerateFormats(int fd) {
  std::vector<V4l2Format> formats;
  for (uint32_t index = 0; index < kMaxEnumEntries; ++index) {
    v4l2_fmtdesc desc{};
    desc.index = index;
    desc.type = V4L2_BUF_TYPE_VIDEO_CAPTURE;
    if (xioctl(fd, VIDIOC_ENUM_FMT, &desc) < 0) {
      break;
    }
    V4l2Format format;
    format.fourcc = desc.pixelformat;
    for (uint32_t size_index = 0; size_index < kMaxEnumEntries; ++size_index) {
      v4l2_frmsizeenum size{};
      size.index = size_index;
      size.pixel_format = desc.pixelformat;
      if (xioctl(fd, VIDIOC_ENUM_FRAMESIZES, &size) < 0) {
        break;
      }
      if (size.type == V4L2_FRMSIZE_TYPE_DISCRETE) {
        format.sizes.emplace_back(size.discrete.width, size.discrete.height);
      } else {
        format.range =
            libcamera::SizeRange(libcamera::Size(size.stepwise.min_width, size.stepwise.min_height),
                                 libcamera::Size(size.stepwise.max_width, size.stepwise.max_height),
                                 size.stepwise.step_width, size.stepwise.step_height);
        break;
      }
    }
    formats.push_back(std::move(format));
  }
  return formats;
}

bool isDirectIrFormat(uint32_t fourcc) {
  return fourcc == V4L2_PIX_FMT_GREY || fourcc == V4L2_PIX_FMT_NV12 ||
         fourcc == V4L2_PIX_FMT_NV21 || fourcc == V4L2_PIX_FMT_YUV420;
}

bool convertFrame(uint32_t fourcc, const uint8_t* data, size_t bytes_used, int width, int height,
                  int stride, ImageRGB& out) {
  switch (fourcc) {
    case V4L2_PIX_FMT_YUYV:
      return yuyvToRgb(data, bytes_used, width, height, stride, out);
    case V4L2_PIX_FMT_MJPEG:
      return mjpegToRgb(data, bytes_used, out);
    case V4L2_PIX_FMT_GREY:
      return greyToRgb(data, bytes_used, width, height, stride, out);
    case V4L2_PIX_FMT_NV12:
    case V4L2_PIX_FMT_NV21: {
      if (width <= 0 || height <= 0) {
        return false;
      }
      const size_t y_stride =
          std::max<size_t>(static_cast<size_t>(std::max(stride, 0)), static_cast<size_t>(width));
      const size_t y_size = y_stride * static_cast<size_t>(height);
      if (bytes_used <= y_size) {
        return false;
      }
      return nv12ToRgb(data, y_size, static_cast<int>(y_stride), data + y_size, bytes_used - y_size,
                       static_cast<int>(y_stride), width, height, fourcc == V4L2_PIX_FMT_NV21, out);
    }
    case V4L2_PIX_FMT_YUV420: {
      if (width <= 0 || height <= 0) {
        return false;
      }
      const size_t y_stride =
          std::max<size_t>(static_cast<size_t>(std::max(stride, 0)), static_cast<size_t>(width));
      const size_t y_size = y_stride * static_cast<size_t>(height);
      const size_t uv_stride = (y_stride + 1) / 2;
      const size_t chroma_h = (static_cast<size_t>(height) + 1) / 2;
      const size_t u_size = uv_stride * chroma_h;
      if (bytes_used < y_size + u_size * 2) {
        return false;
      }
      return yuv420ToRgb(data, y_size, static_cast<int>(y_stride), data + y_size, u_size,
                         data + y_size + u_size, bytes_used - y_size - u_size,
                         static_cast<int>(uv_stride), width, height, out);
    }
    case V4L2_PIX_FMT_RGB24:
      return packedRgbToRgb(data, bytes_used, width, height, stride, PackedRgbLayout::kRgb24, out);
    case V4L2_PIX_FMT_BGR24:
      return packedRgbToRgb(data, bytes_used, width, height, stride, PackedRgbLayout::kBgr24, out);
    default:
      return false;
  }
}

}  // namespace

std::optional<libcamera::PixelFormat> pixelFormatFromV4l2(uint32_t fourcc) {
  for (const auto& mapping : fourccMappings()) {
    if (mapping.fourcc == fourcc) {
      return mapping.pixel_format;
    }
  }
  return std::nullopt;
}

std::optional<uint32_t> pickV4l2Format(const std::vector<uint32_t>& available,
                                       CameraCaptureFormat format) {
  return pickV4l2FormatExcluding(available, format, {});
}

std::optional<uint32_t> pickV4l2FormatExcluding(const std::vector<uint32_t>& available,
                                                CameraCaptureFormat format,
                                                const std::vector<uint32_t>& excluded_fourccs) {
  auto isExcluded = [&](uint32_t fourcc) {
    return std::find(excluded_fourccs.begin(), excluded_fourccs.end(), fourcc) !=
           excluded_fourccs.end();
  };
  if (format == CameraCaptureFormat::DirectV4L2Grey) {
    // Prefer native GREY, then planar 4:2:0 (many Windows Hello IR nodes, e.g.
    // Dell WB7022, expose their monochrome IR stream only as NV12).
    for (const uint32_t preferred :
         {V4L2_PIX_FMT_GREY, V4L2_PIX_FMT_NV12, V4L2_PIX_FMT_NV21, V4L2_PIX_FMT_YUV420}) {
      if (!isExcluded(preferred) &&
          std::find(available.begin(), available.end(), preferred) != available.end()) {
        return preferred;
      }
    }
    return std::nullopt;
  }
  for (const auto& candidate : pixelFormatPreference(format)) {
    for (const uint32_t fourcc : available) {
      if (!isExcluded(fourcc) && pixelFormatFromV4l2(fourcc) == candidate) {
        return fourcc;
      }
    }
  }
  return std::nullopt;
}

bool isVideoCharDevice(mode_t mode, dev_t rdev) {
  return S_ISCHR(mode) && major(rdev) == kVideoMajor;
}

uint32_t v4l2BytesPerLine(uint32_t fourcc, uint32_t width, uint32_t reported) {
  if (reported != 0) {
    return reported;
  }
  switch (fourcc) {
    case V4L2_PIX_FMT_YUYV:
      return width * 2;
    case V4L2_PIX_FMT_GREY:
    case V4L2_PIX_FMT_NV12:
    case V4L2_PIX_FMT_NV21:
    case V4L2_PIX_FMT_YUV420:
      return width;
    case V4L2_PIX_FMT_RGB24:
    case V4L2_PIX_FMT_BGR24:
      return width * 3;
    default:
      return 0;
  }
}

std::unique_ptr<V4l2CaptureSession> V4l2CaptureSession::open(
    const std::string& device_path, CameraCaptureFormat requested_format, int warmup_frames,
    int capture_timeout_ms, const std::vector<uint32_t>& exclude_fourccs) {
  auto session = std::unique_ptr<V4l2CaptureSession>(
      new V4l2CaptureSession(device_path, requested_format, warmup_frames, capture_timeout_ms));
  if (!session->setup(requested_format, exclude_fourccs)) {
    return nullptr;
  }
  return session;
}

V4l2CaptureSession::V4l2CaptureSession(std::string device_path,
                                       CameraCaptureFormat requested_format, int warmup_frames,
                                       int capture_timeout_ms)
    : device_path_(std::move(device_path)),
      is_grey_(requested_format != CameraCaptureFormat::Default),
      warmup_frames_(std::max(0, warmup_frames)),
      capture_timeout_ms_(capture_timeout_ms) {}

bool V4l2CaptureSession::setup(CameraCaptureFormat requested_format,
                               const std::vector<uint32_t>& exclude_fourccs) {
  fd_ = openDevice(device_path_);
  if (fd_ < 0 || !isStreamingCapture(fd_, device_path_)) {
    return false;
  }

  const auto formats = enumerateFormats(fd_);
  std::vector<uint32_t> available;
  for (const auto& format : formats) {
    available.push_back(format.fourcc);
  }
  const auto picked = pickV4l2FormatExcluding(available, requested_format, exclude_fourccs);
  if (!picked) {
    spdlog::error(
        "FaceAuth: Camera '{}' exposes none of the required pixel formats (available: {})",
        device_path_, listFourccs(available));
    return false;
  }
  const auto& picked_format =
      *std::find_if(formats.begin(), formats.end(),
                    [&](const V4l2Format& format) { return format.fourcc == *picked; });

  v4l2_format fmt{};
  fmt.type = V4L2_BUF_TYPE_VIDEO_CAPTURE;
  const libcamera::PixelFormat pixel_format = *pixelFormatFromV4l2(*picked);
  // v4l2loopback without a producer offers up to 8192x8192, so a range is
  // capped like a discrete list rather than taken at its maximum.
  const auto size = picked_format.range ? pickCaptureSizeInRange(*picked_format.range, pixel_format)
                                        : pickCaptureSize(picked_format.sizes, pixel_format);
  if (size) {
    fmt.fmt.pix.width = size->width;
    fmt.fmt.pix.height = size->height;
  } else {
    if (xioctl(fd_, VIDIOC_G_FMT, &fmt) < 0) {
      spdlog::error("FaceAuth: Failed to read format of camera '{}': {}", device_path_,
                    std::strerror(errno));
      return false;
    }
    spdlog::warn("FaceAuth: Camera '{}' reports no usable sizes for {}; using default {}x{}",
                 device_path_, fourccToString(*picked), fmt.fmt.pix.width, fmt.fmt.pix.height);
  }
  fmt.fmt.pix.pixelformat = *picked;
  fmt.fmt.pix.field = V4L2_FIELD_ANY;
  const uint32_t requested_width = fmt.fmt.pix.width;
  const uint32_t requested_height = fmt.fmt.pix.height;

  if (xioctl(fd_, VIDIOC_S_FMT, &fmt) < 0) {
    spdlog::error("FaceAuth: Failed to configure camera '{}': {}", device_path_,
                  std::strerror(errno));
    return false;
  }
  if (requested_format == CameraCaptureFormat::DirectV4L2Grey &&
      !isDirectIrFormat(fmt.fmt.pix.pixelformat)) {
    spdlog::error("FaceAuth: IR camera '{}' did not negotiate GREY or planar 4:2:0 (got {})",
                  device_path_, fourccToString(fmt.fmt.pix.pixelformat));
    return false;
  }
  if (!pixelFormatFromV4l2(fmt.fmt.pix.pixelformat)) {
    spdlog::error(
        "FaceAuth: Camera '{}' adjusted configuration to unsupported format {} (available: {})",
        device_path_, fourccToString(fmt.fmt.pix.pixelformat), listFourccs(available));
    return false;
  }
  if (fmt.fmt.pix.pixelformat != *picked || fmt.fmt.pix.width != requested_width ||
      fmt.fmt.pix.height != requested_height) {
    spdlog::warn("FaceAuth: Camera '{}' adjusted configuration from {}x{}-{} to {}x{}-{}",
                 device_path_, requested_width, requested_height, fourccToString(*picked),
                 fmt.fmt.pix.width, fmt.fmt.pix.height, fourccToString(fmt.fmt.pix.pixelformat));
  }

  fourcc_ = fmt.fmt.pix.pixelformat;
  width_ = static_cast<int>(fmt.fmt.pix.width);
  height_ = static_cast<int>(fmt.fmt.pix.height);
  stride_ =
      static_cast<int>(v4l2BytesPerLine(fourcc_, fmt.fmt.pix.width, fmt.fmt.pix.bytesperline));

  if (is_grey_ && fourcc_ != V4L2_PIX_FMT_GREY) {
    spdlog::warn("FaceAuth: Camera '{}' exposes no GREY format; falling back to decoded {} capture",
                 device_path_, fourccToString(fourcc_));
  }

  if (!startStreaming()) {
    return false;
  }
  spdlog::debug("FaceAuth: Camera '{}' configured as {}x{}-{} via V4L2 (available: {})",
                device_path_, width_, height_, fourccToString(fourcc_), listFourccs(available));
  return true;
}

bool V4l2CaptureSession::startStreaming() {
  v4l2_requestbuffers request{};
  request.count = kBufferCount;
  request.type = V4L2_BUF_TYPE_VIDEO_CAPTURE;
  request.memory = V4L2_MEMORY_MMAP;
  if (xioctlRetryBusy(fd_, VIDIOC_REQBUFS, &request) < 0) {
    spdlog::error("FaceAuth: Failed to allocate buffers for '{}': {}", device_path_,
                  std::strerror(errno));
    return false;
  }
  if (request.count == 0) {
    spdlog::error("FaceAuth: Camera '{}' granted no buffers", device_path_);
    return false;
  }
  buffers_requested_ = true;

  for (uint32_t index = 0; index < request.count; ++index) {
    v4l2_buffer buffer{};
    buffer.type = V4L2_BUF_TYPE_VIDEO_CAPTURE;
    buffer.memory = V4L2_MEMORY_MMAP;
    buffer.index = index;
    if (xioctl(fd_, VIDIOC_QUERYBUF, &buffer) < 0) {
      spdlog::error("FaceAuth: Failed to query buffer for '{}': {}", device_path_,
                    std::strerror(errno));
      return false;
    }
    void* data = mmap(nullptr, buffer.length, PROT_READ, MAP_SHARED, fd_, buffer.m.offset);
    if (data == MAP_FAILED) {
      spdlog::error("FaceAuth: Failed to mmap buffer for '{}'", device_path_);
      return false;
    }
    buffers_.push_back(Buffer{data, buffer.length});
  }

  for (uint32_t index = 0; index < buffers_.size(); ++index) {
    if (!requeue(index)) {
      return false;
    }
  }

  int type = V4L2_BUF_TYPE_VIDEO_CAPTURE;
  if (xioctlRetryBusy(fd_, VIDIOC_STREAMON, &type) < 0) {
    spdlog::error("FaceAuth: Failed to start camera '{}': {}", device_path_, std::strerror(errno));
    return false;
  }
  streaming_ = true;
  return true;
}

ImageRGB V4l2CaptureSession::capture() {
  if (!isOpen()) {
    return {};
  }

  const bool has_timeout = capture_timeout_ms_ > 0;
  const auto deadline = std::chrono::steady_clock::now() +
                        std::chrono::milliseconds(std::max(0, capture_timeout_ms_));

  if (!drainPending()) {
    close();
    return {};
  }

  struct Source {
    using Frame = Dequeued;
    V4l2CaptureSession& session;
    std::chrono::steady_clock::time_point deadline;
    bool has_timeout;

    bool next(Frame& frame) { return session.waitForBuffer(deadline, has_timeout, frame); }
    bool requeue(const Frame& frame) { return session.requeue(frame.index); }
    bool read(const Frame& frame, ImageRGB& out) {
      return session.frameUsable(frame) && session.extractFrame(frame, out);
    }
    bool isOpen() const { return session.isOpen(); }
  };
  Source source{*this, deadline, has_timeout};

  // Colour warms up once. Grey/IR warms up on every capture so the emitter and
  // auto-exposure settle.
  const int discard_count = (is_grey_ || !warmed_up_) ? warmup_frames_ : 0;
  warmed_up_ = true;
  CaptureOutcome outcome =
      captureBestFrame(source, discard_count, is_grey_ ? kIrCaptureSampleFrames : 1, device_path_);
  if (outcome.broken) {
    close();
  }
  return std::move(outcome.image);
}

bool V4l2CaptureSession::waitForBuffer(std::chrono::steady_clock::time_point deadline,
                                       bool has_timeout, Dequeued& out) {
  while (true) {
    v4l2_buffer buffer{};
    buffer.type = V4L2_BUF_TYPE_VIDEO_CAPTURE;
    buffer.memory = V4L2_MEMORY_MMAP;
    if (xioctl(fd_, VIDIOC_DQBUF, &buffer) == 0) {
      if (buffer.index >= buffers_.size()) {
        spdlog::error("FaceAuth: Camera '{}' returned invalid buffer {}", device_path_,
                      buffer.index);
        close();
        return false;
      }
      out.index = buffer.index;
      out.bytes_used = std::min<size_t>(buffer.bytesused, buffers_[buffer.index].length);
      out.error = (buffer.flags & V4L2_BUF_FLAG_ERROR) != 0;
      return true;
    }
    if (errno == ENODEV) {
      spdlog::error("FaceAuth: Camera '{}' was disconnected", device_path_);
      close();
      return false;
    }
    if (errno != EAGAIN) {
      spdlog::error("FaceAuth: Failed to dequeue frame from '{}': {}", device_path_,
                    std::strerror(errno));
      close();
      return false;
    }

    int timeout_ms = -1;
    if (has_timeout) {
      const auto remaining =
          std::chrono::ceil<std::chrono::milliseconds>(deadline - std::chrono::steady_clock::now());
      timeout_ms = static_cast<int>(std::max<int64_t>(0, remaining.count()));
    }
    pollfd pfd{fd_, POLLIN, 0};
    const int ret = poll(&pfd, 1, timeout_ms);
    if (ret < 0 && errno == EINTR) {
      continue;
    }
    if (ret < 0) {
      spdlog::error("FaceAuth: Failed to poll camera '{}': {}", device_path_, std::strerror(errno));
      close();
      return false;
    }
    if (ret == 0) {
      spdlog::error("FaceAuth: Timed out waiting for frame from '{}'", device_path_);
      close();
      return false;
    }
    if (!(pfd.revents & POLLIN) && (pfd.revents & (POLLERR | POLLHUP | POLLNVAL))) {
      spdlog::error("FaceAuth: Camera '{}' was disconnected", device_path_);
      close();
      return false;
    }
  }
}

bool V4l2CaptureSession::drainPending() {
  for (size_t i = 0; i < buffers_.size(); ++i) {
    v4l2_buffer buffer{};
    buffer.type = V4L2_BUF_TYPE_VIDEO_CAPTURE;
    buffer.memory = V4L2_MEMORY_MMAP;
    if (xioctl(fd_, VIDIOC_DQBUF, &buffer) < 0) {
      if (errno == EAGAIN) {
        return true;
      }
      spdlog::error("FaceAuth: Failed to drain frames from '{}': {}", device_path_,
                    std::strerror(errno));
      return false;
    }
    if (!requeue(buffer.index)) {
      return false;
    }
  }
  return true;
}

bool V4l2CaptureSession::requeue(uint32_t index) {
  v4l2_buffer buffer{};
  buffer.type = V4L2_BUF_TYPE_VIDEO_CAPTURE;
  buffer.memory = V4L2_MEMORY_MMAP;
  buffer.index = index;
  if (xioctl(fd_, VIDIOC_QBUF, &buffer) < 0) {
    spdlog::error("FaceAuth: Failed to requeue buffer for '{}': {}", device_path_,
                  std::strerror(errno));
    return false;
  }
  return true;
}

bool V4l2CaptureSession::frameUsable(const Dequeued& frame) const {
  if (!frame.error && frame.bytes_used > 0) {
    return true;
  }
  spdlog::debug("FaceAuth: Dropping frame (error={}, bytesused={}) from '{}'", frame.error,
                frame.bytes_used, device_path_);
  return false;
}

bool V4l2CaptureSession::extractFrame(const Dequeued& frame, ImageRGB& out) {
  const auto* data = static_cast<const uint8_t*>(buffers_[frame.index].data);
  if (!convertFrame(fourcc_, data, frame.bytes_used, width_, height_, stride_, out)) {
    spdlog::error("FaceAuth: Failed to convert frame from '{}'", device_path_);
    return false;
  }
  // Only MJPEG can differ: it decodes at its own header size.
  if ((out.width != width_ || out.height != height_) && !warned_frame_size_) {
    warned_frame_size_ = true;
    spdlog::warn("FaceAuth: Camera '{}' sends {}x{} frames, configured {}x{}", device_path_,
                 out.width, out.height, width_, height_);
  }
  return true;
}

void V4l2CaptureSession::close() {
  if (fd_ < 0) {
    return;
  }
  // After an unplug these ioctls fail. Closing the fd still frees everything.
  if (streaming_) {
    int type = V4L2_BUF_TYPE_VIDEO_CAPTURE;
    if (xioctl(fd_, VIDIOC_STREAMOFF, &type) < 0) {
      spdlog::debug("FaceAuth: STREAMOFF failed for '{}': {}", device_path_, std::strerror(errno));
    }
    streaming_ = false;
  }
  for (const auto& buffer : buffers_) {
    munmap(buffer.data, buffer.length);
  }
  buffers_.clear();
  if (buffers_requested_) {
    v4l2_requestbuffers request{};
    request.count = 0;
    request.type = V4L2_BUF_TYPE_VIDEO_CAPTURE;
    request.memory = V4L2_MEMORY_MMAP;
    if (xioctl(fd_, VIDIOC_REQBUFS, &request) < 0) {
      spdlog::debug("FaceAuth: Failed to free buffers for '{}': {}", device_path_,
                    std::strerror(errno));
    }
    buffers_requested_ = false;
  }
  ::close(fd_);
  fd_ = -1;
}

std::vector<CameraFormatDesc> listV4l2Formats(const std::string& device_path) {
  std::vector<CameraFormatDesc> result;
  const int fd = openDevice(device_path);
  if (fd < 0) {
    return result;
  }
  if (isStreamingCapture(fd, device_path)) {
    for (const auto& format : enumerateFormats(fd)) {
      CameraFormatDesc desc;
      const auto pixel_format = pixelFormatFromV4l2(format.fourcc);
      desc.pixel_format = pixel_format ? pixel_format->toString() : fourccToString(format.fourcc);
      desc.supported = pixel_format.has_value();
      for (const auto& size : format.sizes) {
        desc.sizes.emplace_back(static_cast<int>(size.width), static_cast<int>(size.height));
      }
      if (format.range) {
        for (const auto& size : {format.range->min, format.range->max}) {
          desc.sizes.emplace_back(static_cast<int>(size.width), static_cast<int>(size.height));
        }
      }
      result.push_back(std::move(desc));
    }
  }
  ::close(fd);
  return result;
}

bool wakeSharedV4l2Isp(const std::string& rgb_device_path, int timeout_ms) {
  if (rgb_device_path.empty()) {
    return false;
  }
  auto session = V4l2CaptureSession::open(rgb_device_path, CameraCaptureFormat::Default,
                                          /*warmup_frames=*/1, timeout_ms, {V4L2_PIX_FMT_MJPEG});
  if (!session || !session->isOpen()) {
    return false;
  }
  const ImageRGB frame = session->capture();
  session->close();
  return !frame.empty();
}

namespace {

std::optional<std::string> readTrimmedSysfsFile(const std::filesystem::path& path) {
  std::ifstream in(path);
  if (!in.is_open()) {
    return std::nullopt;
  }
  std::string line;
  if (!std::getline(in, line)) {
    return std::nullopt;
  }
  while (!line.empty() && std::isspace(static_cast<unsigned char>(line.back()))) {
    line.pop_back();
  }
  size_t start = 0;
  while (start < line.size() && std::isspace(static_cast<unsigned char>(line[start]))) {
    ++start;
  }
  return line.substr(start);
}

std::optional<uint32_t> parseBoundedUint(const std::string& text, uint32_t min_val,
                                         uint32_t max_val) {
  if (text.empty()) {
    return std::nullopt;
  }
  uint32_t value = 0;
  for (const char ch : text) {
    if (ch < '0' || ch > '9') {
      return std::nullopt;
    }
    const uint32_t digit = static_cast<uint32_t>(ch - '0');
    if (value > (max_val - digit) / 10) {
      return std::nullopt;
    }
    value = value * 10 + digit;
  }
  if (value < min_val || value > max_val) {
    return std::nullopt;
  }
  return value;
}

bool hexByteEquals(const std::string& text, const char* expected_lower) {
  if (text.size() != 2) {
    return false;
  }
  return std::tolower(static_cast<unsigned char>(text[0])) == expected_lower[0] &&
         std::tolower(static_cast<unsigned char>(text[1])) == expected_lower[1];
}

bool pathWithinRoot(const std::filesystem::path& root, const std::filesystem::path& candidate) {
  auto r_it = root.begin();
  auto c_it = candidate.begin();
  for (; r_it != root.end(); ++r_it, ++c_it) {
    if (c_it == candidate.end() || *r_it != *c_it) {
      return false;
    }
  }
  return true;
}

// Root-only cooldown stamp under /run/biopass so a permanently broken camera
// cannot reset-loop across consecutive login retries.
bool claimUsbResetCooldown(const UsbDeviceIds& ids) {
  constexpr const char* kRunDir = "/run/biopass";
  if (::mkdir(kRunDir, 0700) != 0 && errno != EEXIST) {
    return true;  // Read-only or unavailable /run: fall back to in-session bound.
  }
  struct stat dir_st{};
  if (::lstat(kRunDir, &dir_st) != 0 || !S_ISDIR(dir_st.st_mode) || dir_st.st_uid != 0) {
    return true;
  }

  char stamp_path[128];
  std::snprintf(stamp_path, sizeof(stamp_path), "%s/usb-reset-%03u-%03u", kRunDir, ids.busnum,
                ids.devnum);
  const int fd = ::open(stamp_path, O_RDWR | O_CREAT | O_NOFOLLOW | O_CLOEXEC, 0600);
  if (fd < 0) {
    return true;
  }
  struct stat st{};
  bool allowed = true;
  if (::fstat(fd, &st) == 0 && S_ISREG(st.st_mode) && st.st_uid == 0 && st.st_size > 0) {
    const time_t now = std::time(nullptr);
    if (st.st_mtime <= now && (now - st.st_mtime) < kUsbResetCooldownSeconds) {
      allowed = false;
    }
  }
  if (allowed) {
    const char marker = '1';
    if (::pwrite(fd, &marker, 1, 0) < 0) {
      spdlog::debug("FaceAuth: Could not update USB reset cooldown stamp '{}'", stamp_path);
    }
    ::futimens(fd, nullptr);
  }
  ::close(fd);
  return allowed;
}

}  // namespace

std::optional<UsbDeviceIds> resolveUsbVideoDeviceFromSysfs(const std::string& sysfs_root,
                                                           unsigned int video_minor) {
  std::error_code ec;
  const std::filesystem::path canonical_root = std::filesystem::canonical(sysfs_root, ec);
  if (ec) {
    return std::nullopt;
  }
  const std::filesystem::path iface_link =
      canonical_root / "dev" / "char" /
      (std::to_string(kVideoMajor) + ":" + std::to_string(video_minor)) / "device";
  const std::filesystem::path iface_dir = std::filesystem::canonical(iface_link, ec);
  if (ec || !pathWithinRoot(canonical_root, iface_dir)) {
    return std::nullopt;
  }

  // Require USB Video Class (0x0e) on the video interface so we never reset a
  // non-video USB device.
  const auto iface_class = readTrimmedSysfsFile(iface_dir / "bInterfaceClass");
  if (!iface_class || !hexByteEquals(*iface_class, "0e")) {
    return std::nullopt;
  }

  const std::filesystem::path usb_dev_dir = iface_dir.parent_path();
  if (usb_dev_dir.empty() || !pathWithinRoot(canonical_root, usb_dev_dir)) {
    return std::nullopt;
  }

  // Never reset a USB hub (device class 0x09).
  const auto dev_class = readTrimmedSysfsFile(usb_dev_dir / "bDeviceClass");
  if (dev_class && hexByteEquals(*dev_class, "09")) {
    return std::nullopt;
  }

  const auto bus_text = readTrimmedSysfsFile(usb_dev_dir / "busnum");
  const auto dev_text = readTrimmedSysfsFile(usb_dev_dir / "devnum");
  if (!bus_text || !dev_text) {
    return std::nullopt;
  }
  const auto busnum = parseBoundedUint(*bus_text, 1, 255);
  const auto devnum = parseBoundedUint(*dev_text, 1, 127);
  if (!busnum || !devnum) {
    return std::nullopt;
  }
  return UsbDeviceIds{*busnum, *devnum};
}

bool resetUsbCameraDevice(const std::string& v4l2_device_path,
                          std::chrono::milliseconds reenum_timeout,
                          const std::atomic<bool>* cancel_signal) {
  if (v4l2_device_path.empty()) {
    return false;
  }
  if (::geteuid() != 0) {
    spdlog::info("FaceAuth: Skipping USB reset for '{}' (requires root privileges)",
                 v4l2_device_path);
    return false;
  }
  if (cancel_signal != nullptr && cancel_signal->load()) {
    return false;
  }

  const int path_fd = ::open(v4l2_device_path.c_str(), O_PATH | O_CLOEXEC);
  if (path_fd < 0) {
    spdlog::warn("FaceAuth: Cannot pin '{}' for USB reset: {}", v4l2_device_path,
                 std::strerror(errno));
    return false;
  }
  struct stat path_st{};
  const bool is_video =
      ::fstat(path_fd, &path_st) == 0 && isVideoCharDevice(path_st.st_mode, path_st.st_rdev);
  ::close(path_fd);
  if (!is_video) {
    spdlog::warn("FaceAuth: Refusing USB reset for non-V4L2 path '{}'", v4l2_device_path);
    return false;
  }

  const auto ids = resolveUsbVideoDeviceFromSysfs("/sys", minor(path_st.st_rdev));
  if (!ids) {
    spdlog::warn("FaceAuth: '{}' did not resolve to a USB Video Class device; skipping USB reset",
                 v4l2_device_path);
    return false;
  }
  if (!claimUsbResetCooldown(*ids)) {
    spdlog::info("FaceAuth: USB reset cooldown active for bus {:03d} dev {:03d}; skipping",
                 ids->busnum, ids->devnum);
    return false;
  }

  char usb_node[64];
  std::snprintf(usb_node, sizeof(usb_node), "/dev/bus/usb/%03u/%03u", ids->busnum, ids->devnum);
  const int usb_fd = ::open(usb_node, O_WRONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK);
  if (usb_fd < 0) {
    spdlog::warn("FaceAuth: Failed to open '{}' for USB reset: {}", usb_node, std::strerror(errno));
    return false;
  }
  struct stat usb_st{};
  const unsigned int expected_minor = (ids->busnum - 1u) * 128u + (ids->devnum - 1u);
  if (::fstat(usb_fd, &usb_st) != 0 || !S_ISCHR(usb_st.st_mode) ||
      major(usb_st.st_rdev) != kUsbDeviceMajor || minor(usb_st.st_rdev) != expected_minor) {
    spdlog::warn("FaceAuth: Refusing USB reset on unexpected device node '{}'", usb_node);
    ::close(usb_fd);
    return false;
  }

  spdlog::warn("FaceAuth: Issuing opt-in USBDEVFS_RESET on '{}' (from '{}')", usb_node,
               v4l2_device_path);
  const int rc = xioctl(usb_fd, USBDEVFS_RESET, nullptr);
  const int reset_errno = errno;
  ::close(usb_fd);
  if (rc < 0) {
    spdlog::warn("FaceAuth: USBDEVFS_RESET on '{}' failed: {}", usb_node,
                 std::strerror(reset_errno));
    return false;
  }

  // Wait briefly for the driver to unbind/rebind, then poll until the V4L2 node
  // (or its stable by-id/by-path symlink) is ready again.
  const auto deadline = std::chrono::steady_clock::now() + reenum_timeout;
  if (!sleepUnlessCancelled(std::chrono::milliseconds(250), cancel_signal)) {
    return false;
  }
  while (std::chrono::steady_clock::now() < deadline) {
    if (cancel_signal != nullptr && cancel_signal->load()) {
      return false;
    }
    struct stat node_st{};
    if (::stat(v4l2_device_path.c_str(), &node_st) == 0 &&
        isVideoCharDevice(node_st.st_mode, node_st.st_rdev)) {
      return true;
    }
    if (!sleepUnlessCancelled(std::chrono::milliseconds(100), cancel_signal)) {
      return false;
    }
  }
  spdlog::warn("FaceAuth: Timed out waiting for '{}' to reappear after USB reset",
               v4l2_device_path);
  return false;
}

}  // namespace biopass
