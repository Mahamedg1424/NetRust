package com.netrust.app.ui

import android.content.Context
import android.graphics.Bitmap
import android.graphics.BitmapFactory
import android.net.Uri
import androidx.core.content.FileProvider
import com.google.zxing.BarcodeFormat
import com.google.zxing.BinaryBitmap
import com.google.zxing.DecodeHintType
import com.google.zxing.EncodeHintType
import com.google.zxing.MultiFormatReader
import com.google.zxing.qrcode.QRCodeWriter
import com.google.zxing.RGBLuminanceSource
import com.google.zxing.common.HybridBinarizer
import com.google.zxing.qrcode.decoder.ErrorCorrectionLevel
import java.io.File
import java.io.FileOutputStream
import java.nio.charset.StandardCharsets

/**
 * Crisp QR generation and bounded still-image decoding for profile sharing.
 *
 * The returned matrix always contains a four-module white quiet zone. It is
 * rendered with pure black and white pixels at an integer scale, so module
 * edges stay sharp on both dark and light system themes.
 */
object QrCodec {
    const val QUIET_ZONE = 4
    // Version-40-M byte-mode capacity (including mode/count headers).
    const val MAX_TEXT_BYTES = 2331
    const val MAX_IMAGE_SIDE = 4096
    const val MAX_IMAGE_PIXELS = 16 * 1024 * 1024
    private const val EXPORT_DIR = "profile_exports"
    private const val MAX_DECODED_IMAGE_SIDE = 2048

    data class Matrix(val width: Int, val modules: BooleanArray) {
        fun isDark(x: Int, y: Int): Boolean =
            x in 0 until width && y in 0 until width && modules[y * width + x]
    }

    /** Encode UTF-8 text with error-correction M and a four-module quiet zone. */
    fun encode(text: String): Matrix {
        val byteCount = text.toByteArray(StandardCharsets.UTF_8).size
        require(text.isNotEmpty() && byteCount <= MAX_TEXT_BYTES) {
            "This profile URI is $byteCount bytes; a QR code holds at most $MAX_TEXT_BYTES."
        }
        val hints = mapOf(
            EncodeHintType.ERROR_CORRECTION to ErrorCorrectionLevel.M,
            EncodeHintType.CHARACTER_SET to "UTF-8",
            EncodeHintType.MARGIN to 0,
        )
        val bits = QRCodeWriter().encode(text, BarcodeFormat.QR_CODE, 0, 0, hints)
        val symbol = bits.width
        val width = symbol + QUIET_ZONE * 2
        val modules = BooleanArray(width * width)
        for (y in 0 until symbol) {
            for (x in 0 until symbol) {
                if (bits[x, y]) {
                    modules[(y + QUIET_ZONE) * width + x + QUIET_ZONE] = true
                }
            }
        }
        return Matrix(width, modules)
    }

    /**
     * Write a PNG QR into the app's private cache export directory and return
     * its FileProvider URI. Only this app's `profile_exports/` path is shared.
     */
    fun writePng(context: Context, matrix: Matrix, fileName: String = "netrust-profile-qr.png"): Uri {
        val bitmap = renderBitmap(matrix)
        val directory = File(context.cacheDir, EXPORT_DIR).apply { mkdirs() }
        // Remove stale QR images so the cache cannot grow across long sessions.
        directory.listFiles()?.filter { it.name.endsWith(".png") }?.forEach { it.delete() }
        val file = File(directory, fileName)
        try {
            FileOutputStream(file).use { output ->
                check(bitmap.compress(Bitmap.CompressFormat.PNG, 100, output)) {
                    "Could not encode the QR PNG."
                }
            }
        } finally {
            bitmap.recycle()
        }
        return FileProvider.getUriForFile(
            context,
            "${context.packageName}.fileprovider",
            file,
        )
    }

    /**
     * Expand each module into an integer pixel block (nearest-neighbor, no
     * interpolation) with pure black/white ARGB values. Four-quiet-zone white
     * modules remain white even when the surrounding app is in dark mode.
     */
    fun renderBitmap(matrix: Matrix, targetPx: Int = 512): Bitmap {
        val scale = maxOf(4, targetPx / matrix.width)
        val side = matrix.width * scale
        val pixels = IntArray(side * side) { index ->
            val module = matrix.modules[(index / side / scale) * matrix.width + (index % side) / scale]
            if (module) 0xFF000000.toInt() else 0xFFFFFFFF.toInt()
        }
        return Bitmap.createBitmap(pixels, side, side, Bitmap.Config.ARGB_8888)
    }

    /**
     * Decode the first QR code in a bounded PNG/JPEG/WebP byte array.
     * Supersized images are rejected from their bounds before pixel allocation.
     */
    fun decodeImage(bytes: ByteArray): String? {
        val bounds = BitmapFactory.Options().apply { inJustDecodeBounds = true }
        BitmapFactory.decodeByteArray(bytes, 0, bytes.size, bounds)
        val width = bounds.outWidth
        val height = bounds.outHeight
        if (width <= 0 || height <= 0 || width > MAX_IMAGE_SIDE || height > MAX_IMAGE_SIDE ||
            width.toLong() * height.toLong() > MAX_IMAGE_PIXELS
        ) {
            return null
        }
        // Decode large photos with inSampleSize power-of-two subsampling. The
        // original bounds are already capped above; capping the decoded side at
        // 2048 keeps bitmap + luminance buffers bounded to a few MiB on
        // low-RAM phones instead of allocating ~3x a 4096px ARGB bitmap.
        var sample = 1
        while (width / sample > MAX_DECODED_IMAGE_SIDE || height / sample > MAX_DECODED_IMAGE_SIDE) {
            sample *= 2
        }
        val decodeOptions = BitmapFactory.Options().apply {
            inSampleSize = sample
            inPreferredConfig = Bitmap.Config.ARGB_8888
        }
        val bitmap = BitmapFactory.decodeByteArray(bytes, 0, bytes.size, decodeOptions)
            ?: return null
        try {
            val pixels = IntArray(bitmap.width * bitmap.height)
            bitmap.getPixels(pixels, 0, bitmap.width, 0, 0, bitmap.width, bitmap.height)
            val source = RGBLuminanceSource(bitmap.width, bitmap.height, pixels)
            val binary = BinaryBitmap(HybridBinarizer(source))
            val hints = mapOf(
                DecodeHintType.POSSIBLE_FORMATS to listOf(BarcodeFormat.QR_CODE),
                DecodeHintType.TRY_HARDER to true,
                DecodeHintType.CHARACTER_SET to "UTF-8",
            )
            val text = MultiFormatReader().decode(binary, hints).text
            return text?.takeIf { it.isNotEmpty() && it.toByteArray(StandardCharsets.UTF_8).size <= MAX_TEXT_BYTES }
        } catch (_: Throwable) {
            return null
        } finally {
            bitmap.recycle()
        }
    }
}
