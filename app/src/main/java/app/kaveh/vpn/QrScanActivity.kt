package app.kaveh.vpn

import android.Manifest
import android.app.Activity
import android.content.Intent
import android.content.pm.PackageManager
import android.graphics.ImageFormat
import android.hardware.camera2.*
import android.media.ImageReader
import android.os.Bundle
import android.os.Handler
import android.os.HandlerThread
import android.view.Surface
import android.view.TextureView
import android.widget.FrameLayout
import android.widget.TextView
import android.graphics.Color
import android.view.Gravity
import com.google.zxing.BarcodeFormat
import com.google.zxing.BinaryBitmap
import com.google.zxing.DecodeHintType
import com.google.zxing.MultiFormatReader
import com.google.zxing.PlanarYUVLuminanceSource
import com.google.zxing.common.HybridBinarizer
import java.util.EnumMap

/**
 * QR config import: Camera2 preview + ZXing decode (core 3.5.3).
 * Returns scanned text in EXTRA_QR_TEXT. Low power: analysis frames
 * throttled, camera released on pause/finish.
 */
class QrScanActivity : Activity() {
    private var previewRef: TextureView? = null
    private var camera: CameraDevice? = null
    private var session: CameraCaptureSession? = null
    private var reader: ImageReader? = null
    private var thread: HandlerThread? = null
    private var handler: Handler? = null
    @Volatile private var done = false
    @Volatile private var paused = false
    private var lastDecodeMs = 0L
    /** Guards camera/session/reader/thread/surface state:
     *  open/configure/disconnect callbacks arrive on the
     *  camera handler thread while onPause/onResume run on
     *  the main thread, and the check-then-act guards raced
     *  (pause during open leaked the device; a stale
     *  onConfigured installed a session after close). */
    private val cameraLock = Any()
    /** Bumped on every close; callbacks captured with an old
     *  generation must release what they were handed and
     *  touch nothing. */
    @Volatile private var cameraGen = 0
    private var previewSurface: Surface? = null

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val root = FrameLayout(this)
        val preview = TextureView(this)
        previewRef = preview
        root.addView(preview, FrameLayout.LayoutParams(-1, -1))
        val label = TextView(this).apply {
            text = "QR کانفیگ رو جلوی دوربین بگیر"
            setTextColor(Color.WHITE); textSize = 18f
            gravity = Gravity.CENTER
            setBackgroundColor(0x880A1128.toInt())
            setPadding(24, 24, 24, 24)
        }
        root.addView(label, FrameLayout.LayoutParams(-1, -2).apply {
            gravity = Gravity.BOTTOM
        })
        setContentView(root)
        if (checkSelfPermission(Manifest.permission.CAMERA) !=
            PackageManager.PERMISSION_GRANTED) {
            requestPermissions(arrayOf(Manifest.permission.CAMERA), 7)
        } else startCamera(preview)
        preview.surfaceTextureListener =
            object : TextureView.SurfaceTextureListener {
                override fun onSurfaceTextureAvailable(
                    st: android.graphics.SurfaceTexture, w: Int, h: Int) {
                    if (checkSelfPermission(Manifest.permission.CAMERA) ==
                        PackageManager.PERMISSION_GRANTED) startCamera(preview)
                }
                override fun onSurfaceTextureSizeChanged(
                    st: android.graphics.SurfaceTexture, w: Int, h: Int) {}
                override fun onSurfaceTextureDestroyed(
                    st: android.graphics.SurfaceTexture): Boolean {
                    // We own the texture: close the camera
                    // against it, release it ourselves and
                    // return false. Returning true left the
                    // SurfaceTexture (and the preview Surface
                    // wrapping it) unreleased.
                    closeCamera()
                    try { st.release() } catch (e: Exception) { }
                    return false
                }
                override fun onSurfaceTextureUpdated(
                    st: android.graphics.SurfaceTexture) {}
            }
    }

    override fun onRequestPermissionsResult(requestCode: Int,
            permissions: Array<out String>, grantResults: IntArray) {
        if (grantResults.firstOrNull() != PackageManager.PERMISSION_GRANTED) {
            setResult(RESULT_CANCELED); finish()
        } else {
            // Granted just now: actually start the camera (audit bug:
            // first-time QR scan sat on a black preview forever).
            previewRef?.let { startCamera(it) }
        }
    }

    private fun startCamera(preview: TextureView) {
        val gen: Int
        synchronized(cameraLock) {
            // Guard thread too: permission grant +
            // surface-available both call this and leaked a
            // thread/reader pair. Under the lock so a
            // concurrent closeCamera cannot interleave.
            if (camera != null || thread != null ||
                paused || done || !preview.isAvailable) return
            gen = cameraGen
            thread = HandlerThread("qr").also { it.start() }
            handler = Handler(thread!!.looper)
        }
        val manager = getSystemService(CameraManager::class.java)
        val camId = try {
            manager?.cameraIdList?.firstOrNull { id ->
                manager.getCameraCharacteristics(id)
                    .get(CameraCharacteristics.LENS_FACING) ==
                    CameraCharacteristics.LENS_FACING_BACK
            } ?: manager?.cameraIdList?.firstOrNull()
        } catch (e: Exception) { null }
        if (manager == null || camId == null) {
            // Clean up the thread just started: leaving it
            // non-null blocked every retry (guard above) and
            // leaked it until onPause.
            closeCamera()
            if (!paused && !done) {
                setResult(RESULT_CANCELED); finish()
            }
            return
        }
        val newReader = ImageReader.newInstance(
            1280, 720, ImageFormat.YUV_420_888, 2)
        synchronized(cameraLock) {
            if (gen != cameraGen || paused || done) {
                try { newReader.close() } catch (e: Exception) { }
                return
            }
            reader = newReader
        }
        newReader.setOnImageAvailableListener({ r ->
            val image = r.acquireLatestImage() ?: return@setOnImageAvailableListener
            try {
                val now = System.currentTimeMillis()
                if (!done && now - lastDecodeMs > 250) {
                    lastDecodeMs = now
                    decode(image)?.let { text ->
                        done = true
                        runOnUiThread {
                            setResult(RESULT_OK, Intent()
                                .putExtra(EXTRA_QR_TEXT, text))
                            finish()
                        }
                    }
                }
            } finally { image.close() }
        }, handler)
        try {
            manager.openCamera(camId, object : CameraDevice.StateCallback() {
                override fun onOpened(device: CameraDevice) {
                    // Pause/close during open: this callback
                    // is stale — release the device it was
                    // handed, install nothing.
                    synchronized(cameraLock) {
                        if (done || isFinishing || paused ||
                                gen != cameraGen) {
                            try { device.close() }
                            catch (e: Exception) { }
                            return
                        }
                        camera = device
                    }
                    val st = preview.surfaceTexture
                    val readerSurface = synchronized(cameraLock) {
                        reader?.surface }
                    if (st == null || readerSurface == null) {
                        // No surface: release everything so a
                        // later surface/resume can retry,
                        // instead of a black preview with the
                        // camera held open.
                        closeCamera(); return
                    }
                    try {
                    st.setDefaultBufferSize(1280, 720)
                    val previewSurf = Surface(st)
                    synchronized(cameraLock) {
                        if (gen != cameraGen || paused) {
                            try { previewSurf.release() }
                            catch (e: Exception) { }
                            return
                        }
                        // Owned by us; released in
                        // closeCamera (it used to leak).
                        previewSurface = previewSurf
                    }
                    val surfaces = listOf(previewSurf, readerSurface)
                    device.createCaptureSession(surfaces,
                        object : CameraCaptureSession.StateCallback() {
                            override fun onConfigured(s: CameraCaptureSession) {
                                synchronized(cameraLock) {
                                    if (gen != cameraGen ||
                                            paused || done) {
                                        try { s.close() }
                                        catch (e: Exception) { }
                                        return
                                    }
                                    session = s
                                }
                                try {
                                    val req = device
                                        .createCaptureRequest(
                                            CameraDevice
                                                .TEMPLATE_PREVIEW)
                                        .apply {
                                            surfaces.forEach {
                                                addTarget(it) }
                                            set(CaptureRequest
                                                    .CONTROL_AF_MODE,
                                                CaptureRequest
                                                    .CONTROL_AF_MODE_CONTINUOUS_PICTURE)
                                        }
                                    s.setRepeatingRequest(
                                        req.build(), null, handler)
                                } catch (e: Exception) {
                                    // Session/device closed
                                    // under us (pause race).
                                    if (gen == cameraGen &&
                                            !paused && !done)
                                        closeCamera()
                                }
                            }
                            override fun onConfigureFailed(
                                s: CameraCaptureSession) {
                                // Black preview forever was the
                                // old outcome; fail honestly.
                                closeCamera()
                                if (!paused && !done)
                                    runOnUiThread {
                                        setResult(RESULT_CANCELED)
                                        finish()
                                    }
                            }
                        }, handler)
                    } catch (e: Exception) {
                        // Surface/session died under us
                        // (pause race): cleanup, no crash
                        // on the camera thread.
                        closeCamera()
                    }
                }
                override fun onDisconnected(device: CameraDevice) {
                    device.close()
                    // Full cleanup: leaving session/reader/
                    // thread alive blocked startCamera's
                    // guard on resume (permanent black).
                    // Paused = our own onPause close, not a
                    // reason to finish the activity.
                    val wasPaused = paused
                    closeCamera()
                    if (!wasPaused && !done)
                        runOnUiThread {
                            setResult(RESULT_CANCELED); finish()
                        }
                }
                override fun onError(device: CameraDevice, error: Int) {
                    device.close()
                    val wasPaused = paused
                    closeCamera()
                    if (!wasPaused && !done)
                        runOnUiThread {
                            setResult(RESULT_CANCELED); finish()
                        }
                }
            }, handler)
        } catch (e: Exception) {
            // SecurityException / CameraAccessException /
            // IllegalArgumentException: fail honestly with
            // cleanup instead of crashing or black preview.
            closeCamera()
            if (!paused && !done) {
                setResult(RESULT_CANCELED); finish()
            }
        }
    }

    private fun decode(image: android.media.Image): String? {
        // Whole decode guarded: PlanarYUVLuminanceSource
        // throws when rowStride padding makes
        // dataWidth*dataHeight exceed the buffer, and an
        // exception on the camera handler thread crashed
        // the app instead of skipping one frame.
        return try {
            if (image.planes.isEmpty()) return null
            val plane = image.planes[0]
            if (plane.rowStride < image.width) return null
            val buffer = plane.buffer
            val data = ByteArray(buffer.remaining())
            buffer.get(data)
            if (plane.rowStride.toLong() * image.height >
                    data.size) return null
            val source = PlanarYUVLuminanceSource(
                data, plane.rowStride, image.height, 0, 0,
                image.width, image.height, false)
            val bitmap = BinaryBitmap(HybridBinarizer(source))
            val hints = EnumMap<DecodeHintType, Any>(
                DecodeHintType::class.java)
            hints[DecodeHintType.POSSIBLE_FORMATS] =
                listOf(BarcodeFormat.QR_CODE)
            hints[DecodeHintType.TRY_HARDER] = true
            MultiFormatReader().decode(bitmap, hints).text
        } catch (e: Exception) { null }
    }

    private fun closeCamera() {
        synchronized(cameraLock) {
            // Invalidate every in-flight open/configure
            // callback first; they release what they hold.
            cameraGen++
            try { session?.close() } catch (e: Exception) { }
            try { camera?.close() } catch (e: Exception) { }
            try { reader?.close() } catch (e: Exception) { }
            try { previewSurface?.release() }
            catch (e: Exception) { }
            camera = null; session = null; reader = null
            previewSurface = null
            handler = null
            thread?.quitSafely(); thread = null
        }
    }

    override fun onResume() {
        super.onResume()
        paused = false
        // Camera was released in onPause; restart on return
        // instead of a permanent black preview.
        if (!done && checkSelfPermission(
                Manifest.permission.CAMERA) ==
            PackageManager.PERMISSION_GRANTED)
            previewRef?.let { startCamera(it) }
    }

    override fun onPause() {
        super.onPause()
        paused = true
        closeCamera()
    }

    companion object { const val EXTRA_QR_TEXT = "qr_text" }
}
