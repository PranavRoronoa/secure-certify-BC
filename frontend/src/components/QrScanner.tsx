import { useCallback, useEffect, useRef, useState } from "react";
import jsQR from "jsqr";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Button } from "@/components/ui/button";
import { Camera, ImageUp, SwitchCamera, AlertTriangle, Loader2 } from "lucide-react";

// A QR-code scanner. Uses the native BarcodeDetector when the browser exposes it
// (Chromium) and falls back to jsQR over sampled video frames everywhere else,
// so it works cross-browser. Also decodes a still image the user picks, for
// desktops without a camera. Emits the raw decoded string via onResult — the
// caller decides what a valid payload is (see VerifyCertificate, which pulls the
// verification token out of it).
//
// Note: camera access requires a secure context (https, or http://localhost in
// dev). On plain-http LAN addresses getUserMedia is unavailable; the image
// upload path still works there.

interface QrScannerProps {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  onResult: (text: string) => void;
  title?: string;
  description?: string;
}

// Minimal shape of the experimental BarcodeDetector (not in TS DOM libs yet).
interface BarcodeDetectorLike {
  detect: (source: CanvasImageSource) => Promise<Array<{ rawValue: string }>>;
}
interface BarcodeDetectorCtor {
  new (opts?: { formats?: string[] }): BarcodeDetectorLike;
  getSupportedFormats?: () => Promise<string[]>;
}

const SAMPLE_INTERVAL_MS = 160; // throttle decode attempts to save CPU/battery

const QrScanner = ({ open, onOpenChange, onResult, title, description }: QrScannerProps) => {
  const videoRef = useRef<HTMLVideoElement | null>(null);
  const canvasRef = useRef<HTMLCanvasElement | null>(null);
  const fileInputRef = useRef<HTMLInputElement | null>(null);

  const streamRef = useRef<MediaStream | null>(null);
  const rafRef = useRef<number | null>(null);
  const detectorRef = useRef<BarcodeDetectorLike | null>(null);
  const lastSampleRef = useRef(0);
  const handledRef = useRef(false); // guard against firing onResult twice

  const [facingMode, setFacingMode] = useState<"environment" | "user">("environment");
  const [status, setStatus] = useState<"idle" | "starting" | "scanning" | "error" | "no-camera">(
    "idle",
  );
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  const stopCamera = useCallback(() => {
    if (rafRef.current != null) {
      cancelAnimationFrame(rafRef.current);
      rafRef.current = null;
    }
    if (streamRef.current) {
      streamRef.current.getTracks().forEach((t) => t.stop());
      streamRef.current = null;
    }
    if (videoRef.current) {
      videoRef.current.srcObject = null;
    }
  }, []);

  const finish = useCallback(
    (text: string) => {
      if (handledRef.current) return;
      handledRef.current = true;
      stopCamera();
      onResult(text);
      onOpenChange(false);
    },
    [onOpenChange, onResult, stopCamera],
  );

  // One decode attempt against the current video frame.
  const scanFrame = useCallback(async () => {
    const video = videoRef.current;
    if (!video || handledRef.current) return;

    if (video.readyState !== video.HAVE_ENOUGH_DATA) {
      rafRef.current = requestAnimationFrame(scanFrame);
      return;
    }

    const now = performance.now();
    if (now - lastSampleRef.current >= SAMPLE_INTERVAL_MS) {
      lastSampleRef.current = now;

      // Fast path: native detector.
      if (detectorRef.current) {
        try {
          const codes = await detectorRef.current.detect(video);
          if (codes && codes.length && codes[0].rawValue) {
            finish(codes[0].rawValue);
            return;
          }
        } catch {
          // Fall through to jsQR on any detector hiccup.
        }
      } else {
        // Fallback: sample the frame into a canvas and run jsQR.
        const canvas = canvasRef.current;
        if (canvas) {
          const w = video.videoWidth;
          const h = video.videoHeight;
          if (w && h) {
            canvas.width = w;
            canvas.height = h;
            const ctx = canvas.getContext("2d", { willReadFrequently: true });
            if (ctx) {
              ctx.drawImage(video, 0, 0, w, h);
              const img = ctx.getImageData(0, 0, w, h);
              const found = jsQR(img.data, w, h, { inversionAttempts: "dontInvert" });
              if (found && found.data) {
                finish(found.data);
                return;
              }
            }
          }
        }
      }
    }
    rafRef.current = requestAnimationFrame(scanFrame);
  }, [finish]);

  const startCamera = useCallback(async () => {
    handledRef.current = false;
    setErrorMsg(null);

    if (!navigator.mediaDevices?.getUserMedia) {
      setStatus("no-camera");
      setErrorMsg(
        "Camera access is not available in this browser or context (a camera needs HTTPS, or localhost in development). You can still scan by uploading a photo of the QR code.",
      );
      return;
    }

    setStatus("starting");
    try {
      const stream = await navigator.mediaDevices.getUserMedia({
        video: { facingMode: { ideal: facingMode } },
        audio: false,
      });
      streamRef.current = stream;
      const video = videoRef.current;
      if (!video) return;
      video.srcObject = stream;
      video.setAttribute("playsinline", "true"); // iOS: don't go fullscreen
      await video.play();

      // Prepare a native detector once, if the browser has one.
      const Ctor = (window as unknown as { BarcodeDetector?: BarcodeDetectorCtor }).BarcodeDetector;
      if (Ctor) {
        try {
          const formats = (await Ctor.getSupportedFormats?.()) || [];
          if (!formats.length || formats.includes("qr_code")) {
            detectorRef.current = new Ctor({ formats: ["qr_code"] });
          }
        } catch {
          detectorRef.current = null;
        }
      }

      setStatus("scanning");
      rafRef.current = requestAnimationFrame(scanFrame);
    } catch (err: unknown) {
      const name = (err as { name?: string })?.name;
      setStatus("error");
      if (name === "NotAllowedError" || name === "SecurityError") {
        setErrorMsg(
          "Camera permission was denied. Allow camera access in your browser, or upload a photo of the QR code instead.",
        );
      } else if (name === "NotFoundError" || name === "OverconstrainedError") {
        setStatus("no-camera");
        setErrorMsg("No camera was found. You can upload a photo of the QR code instead.");
      } else {
        setErrorMsg("The camera could not be started. You can upload a photo of the QR code instead.");
      }
    }
  }, [facingMode, scanFrame]);

  // Start/stop with the dialog and when the chosen camera changes.
  useEffect(() => {
    if (open) {
      startCamera();
    } else {
      stopCamera();
      setStatus("idle");
      setErrorMsg(null);
      detectorRef.current = null;
    }
    return () => stopCamera();
  }, [open, startCamera, stopCamera]);

  // Decode a still image the user picks (works without a camera).
  const handleImageFile = useCallback(
    async (file: File) => {
      handledRef.current = false;
      setErrorMsg(null);
      try {
        const bitmap = await createImageBitmap(file);
        const canvas = canvasRef.current || document.createElement("canvas");
        canvas.width = bitmap.width;
        canvas.height = bitmap.height;
        const ctx = canvas.getContext("2d", { willReadFrequently: true });
        if (!ctx) throw new Error("no-canvas");
        ctx.drawImage(bitmap, 0, 0);
        const img = ctx.getImageData(0, 0, bitmap.width, bitmap.height);
        const found = jsQR(img.data, bitmap.width, bitmap.height);
        bitmap.close?.();
        if (found && found.data) {
          finish(found.data);
        } else {
          setErrorMsg("No QR code was found in that image. Try a clearer, closer photo.");
        }
      } catch {
        setErrorMsg("That image could not be read. Try a different photo.");
      }
    },
    [finish],
  );

  const canSwitchCamera = status === "scanning" || status === "starting";

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="sm:max-w-md">
        <DialogHeader>
          <DialogTitle className="flex items-center gap-2">
            <Camera className="h-5 w-5" />
            {title || "Scan QR code"}
          </DialogTitle>
          <DialogDescription>
            {description || "Point your camera at the certificate's QR code."}
          </DialogDescription>
        </DialogHeader>

        <div className="space-y-3">
          <div className="relative aspect-square w-full overflow-hidden rounded-lg border bg-muted">
            {/* Live preview */}
            <video
              ref={videoRef}
              className="h-full w-full object-cover"
              muted
              playsInline
              aria-label="Camera preview"
            />
            {/* Aiming frame */}
            {status === "scanning" && (
              <div className="pointer-events-none absolute inset-0 flex items-center justify-center">
                <div className="h-2/3 w-2/3 rounded-lg border-2 border-primary/80 shadow-[0_0_0_9999px_rgba(0,0,0,0.15)]" />
              </div>
            )}
            {status === "starting" && (
              <div className="absolute inset-0 flex flex-col items-center justify-center gap-2 text-muted-foreground">
                <Loader2 className="h-6 w-6 animate-spin" />
                <span className="text-sm">Starting camera…</span>
              </div>
            )}
            {(status === "error" || status === "no-camera") && (
              <div className="absolute inset-0 flex flex-col items-center justify-center gap-2 p-6 text-center">
                <AlertTriangle className="h-6 w-6 text-muted-foreground" />
                <p className="text-sm text-muted-foreground">{errorMsg}</p>
              </div>
            )}
          </div>

          {errorMsg && status === "scanning" && (
            <p className="text-sm text-destructive">{errorMsg}</p>
          )}

          <div className="flex flex-wrap gap-2">
            <Button
              variant="outline"
              size="sm"
              onClick={() => fileInputRef.current?.click()}
            >
              <ImageUp className="mr-2 h-4 w-4" />
              Upload image
            </Button>
            {canSwitchCamera && (
              <Button
                variant="outline"
                size="sm"
                onClick={() =>
                  setFacingMode((m) => (m === "environment" ? "user" : "environment"))
                }
              >
                <SwitchCamera className="mr-2 h-4 w-4" />
                Switch camera
              </Button>
            )}
            {(status === "error" || status === "no-camera") &&
              navigator.mediaDevices?.getUserMedia && (
                <Button variant="outline" size="sm" onClick={startCamera}>
                  <Camera className="mr-2 h-4 w-4" />
                  Retry camera
                </Button>
              )}
          </div>

          <input
            ref={fileInputRef}
            type="file"
            accept="image/*"
            className="hidden"
            onChange={(e) => {
              const f = e.target.files?.[0];
              if (f) handleImageFile(f);
              e.target.value = ""; // allow re-picking the same file
            }}
          />

          {/* Offscreen work canvas for jsQR / image decode. */}
          <canvas ref={canvasRef} className="hidden" />
        </div>
      </DialogContent>
    </Dialog>
  );
};

export default QrScanner;
