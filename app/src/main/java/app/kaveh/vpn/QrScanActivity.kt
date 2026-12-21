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
    private var lastDecodeMs = 0L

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
                    st: android.graphics.SurfaceTexture) = true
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
        // Guard thread too: permission grant + surface-available
        // both call this and leaked a thread/reader pair.
        if (camera != null || thread != null ||
            !preview.isAvailable) return
        thread = HandlerThread("qr").also { it.start() }
        handler = Handler(thread!!.looper)
        val manager = getSystemService(CameraManager::class.java)
        val camId = manager.cameraIdList.firstOrNull { id ->
            manager.getCameraCharacteristics(id)
                .get(CameraCharacteristics.LENS_FACING) ==
                CameraCharacteristics.LENS_FACING_BACK
        } ?: manager.cameraIdList.firstOrNull() ?: return
        reader = ImageReader.newInstance(1280, 720, ImageFormat.YUV_420_888, 2)
        reader!!.setOnImageAvailableListener({ r ->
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
                    if (done || isFinishing) {
                        device.close(); return
                    }
                    camera = device
                    val st = preview.surfaceTexture ?: return
                    st.setDefaultBufferSize(1280, 720)
                    val surfaces = listOf(Surface(st), reader!!.surface)
                    device.createCaptureSession(surfaces,
                        object : CameraCaptureSession.StateCallback() {
                            override fun onConfigured(s: CameraCaptureSession) {
                                session = s
                                val req = device.createCaptureRequest(
                                    CameraDevice.TEMPLATE_PREVIEW).apply {
                                    surfaces.forEach { addTarget(it) }
                                    set(CaptureRequest.CONTROL_AF_MODE,
                                        CaptureRequest.CONTROL_AF_MODE_CONTINUOUS_PICTURE)
                                }
                                s.setRepeatingRequest(req.build(), null, handler)
                            }
                            override fun onConfigureFailed(
                                s: CameraCaptureSession) {}
                        }, handler)
                }
                override fun onDisconnected(device: CameraDevice) {
                    device.close(); camera = null
                }
                override fun onError(device: CameraDevice, error: Int) {
                    device.close(); camera = null
                }
            }, handler)
        } catch (e: SecurityException) {
            setResult(RESULT_CANCELED); finish()
        }
    }

    private fun decode(image: android.media.Image): String? {
        if (image.planes.isEmpty()) return null
        val plane = image.planes[0]
        if (plane.rowStride < image.width) return null
        val buffer = plane.buffer
        val data = ByteArray(buffer.remaining())
        buffer.get(data)
        val source = PlanarYUVLuminanceSource(
            data, plane.rowStride, image.height, 0, 0,
            image.width, image.height, false)
        val bitmap = BinaryBitmap(HybridBinarizer(source))
        val hints = EnumMap<DecodeHintType, Any>(DecodeHintType::class.java)
        hints[DecodeHintType.POSSIBLE_FORMATS] = listOf(BarcodeFormat.QR_CODE)
        hints[DecodeHintType.TRY_HARDER] = true
        return try {
            MultiFormatReader().decode(bitmap, hints).text
        } catch (e: Exception) { null }
    }

    override fun onResume() {
        super.onResume()
        // Camera was released in onPause; restart on return
        // instead of a permanent black preview.
        if (!done && checkSelfPermission(
                Manifest.permission.CAMERA) ==
            PackageManager.PERMISSION_GRANTED)
            previewRef?.let { startCamera(it) }
    }

    override fun onPause() {
        super.onPause()
        try { session?.close() } catch (e: Exception) { }
        try { camera?.close() } catch (e: Exception) { }
        try { reader?.close() } catch (e: Exception) { }
        camera = null; session = null; reader = null; handler = null
        thread?.quitSafely(); thread = null
    }

    companion object { const val EXTRA_QR_TEXT = "qr_text" }
}
