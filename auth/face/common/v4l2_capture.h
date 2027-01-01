#pragma once

// Direct V4L2 capture for nodes libcamera does not expose (v4l2loopback, a secondary
// UVC IR node).

#include <libcamera/pixel_format.h>
#include <sys/types.h>

#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <optional>
#include <string>
#include <vector>

#include "camera_capture.h"

namespace biopass {

std::optional<libcamera::PixelFormat> pixelFormatFromV4l2(uint32_t fourcc);

std::optional<uint32_t> pickV4l2Format(const std::vector<uint32_t>& available,
                                       CameraCaptureFormat format);

std::optional<uint32_t> pickV4l2FormatExcluding(const std::vector<uint32_t>& available,
                                                CameraCaptureFormat format,
                                                const std::vector<uint32_t>& excluded_fourccs);

// True for a character device with the V4L2 major (81). The fallback opens
// only these: other device nodes can have side effects on open.
bool isVideoCharDevice(mode_t mode, dev_t rdev);

// The driver's bytesperline, or the packed row size when it reports 0.
uint32_t v4l2BytesPerLine(uint32_t fourcc, uint32_t width, uint32_t reported);

class V4l2CaptureSession : public ICameraCaptureSession {
 public:
  static std::unique_ptr<V4l2CaptureSession> open(
      const std::string& device_path, CameraCaptureFormat requested_format, int warmup_frames,
      int capture_timeout_ms, const std::vector<uint32_t>& exclude_fourccs = {});

  ~V4l2CaptureSession() override { close(); }

  bool isOpen() const override { return fd_ >= 0 && streaming_; }
  uint32_t pixelFormat() const { return fourcc_; }
  ImageRGB capture() override;

  void close();

 private:
  struct Buffer {
    void* data = nullptr;
    size_t length = 0;
  };

  struct Dequeued {
    uint32_t index = 0;
    size_t bytes_used = 0;
    bool error = false;
  };

  V4l2CaptureSession(std::string device_path, CameraCaptureFormat requested_format,
                     int warmup_frames, int capture_timeout_ms);

  bool setup(CameraCaptureFormat requested_format, const std::vector<uint32_t>& exclude_fourccs);
  bool startStreaming();
  bool waitForBuffer(std::chrono::steady_clock::time_point deadline, bool has_timeout,
                     Dequeued& out);
  bool drainPending();
  bool requeue(uint32_t index);
  bool frameUsable(const Dequeued& frame) const;
  bool extractFrame(const Dequeued& frame, ImageRGB& out);

  std::string device_path_;
  bool is_grey_ = false;
  int warmup_frames_ = 0;
  int capture_timeout_ms_ = 0;
  bool warmed_up_ = false;

  int fd_ = -1;
  bool buffers_requested_ = false;
  bool streaming_ = false;
  std::vector<Buffer> buffers_;

  uint32_t fourcc_ = 0;
  int width_ = 0;
  int height_ = 0;
  int stride_ = 0;
  bool warned_frame_size_ = false;
};

std::vector<CameraFormatDesc> listV4l2Formats(const std::string& device_path);

// Briefly streams two uncompressed frames on `rgb_device_path` (excluding MJPEG)
// and closes it cleanly to wake dual-stream UVC ISPs whose paired IR node stalls
// at 0 frames after cold boot or probe errors.
bool wakeSharedV4l2Isp(const std::string& rgb_device_path, int timeout_ms = 2000);

struct UsbDeviceIds {
  uint32_t busnum = 0;
  uint32_t devnum = 0;
  bool operator==(const UsbDeviceIds&) const = default;
};

// Resolves a V4L2 video minor to its parent USB Video Class (0x0e) device's
// (busnum, devnum) via sysfs, rejecting hubs (0x09) and non-UVC devices.
std::optional<UsbDeviceIds> resolveUsbVideoDeviceFromSysfs(const std::string& sysfs_root,
                                                           unsigned int video_minor);

// Opt-in Tier-2 failsafe: when running as root, pins `v4l2_device_path`,
// verifies it belongs to a USB Video Class device via sysfs, enforces a
// per-device cooldown, issues USBDEVFS_RESET on `/dev/bus/usb/<bus>/<dev>`,
// and waits boundedly for `v4l2_device_path` to reappear as a V4L2 node.
bool resetUsbCameraDevice(
    const std::string& v4l2_device_path,
    std::chrono::milliseconds reenum_timeout = std::chrono::milliseconds(2500),
    const std::atomic<bool>* cancel_signal = nullptr);

}  // namespace biopass
