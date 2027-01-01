// SPDX-License-Identifier: MIT OR Apache-2.0
// Collects icereport's `source: platform` fields on Linux, for the JVM. Rules: docs/BINDINGS.md
//
//   val values = collect(listOf("os.family", "hw.cpu"))
//
// It reads only what the named fields need, when it is called, and starts no program. What it can't
// read or doesn't know for certain is left out. The app adds what only it knows: the GPU's name
// ([gpuModel]), its driver, the displays, the interface language.
//
// include/icereport_platform.hpp is its twin: both must pass tests/bindings/collect.json.
package icereport.platform

import java.io.File
import java.io.IOException
import java.util.Locale
import java.util.TimeZone
import kotlin.math.abs

/** Everything the collector can touch. Tests replace it. */
open class Computer {
    /** As Latin-1, so that every byte is one character, as in C++. */
    open fun read(path: String): String? = try {
        // /proc/cpuinfo has about 1.5 kB per core.
        File(path).inputStream().use { it.readNBytes(4 shl 20) }
            .toString(Charsets.ISO_8859_1).ifEmpty { null }
    } catch (_: IOException) {
        null
    } catch (_: SecurityException) {
        null
    }

    open fun exists(path: String): Boolean = File(path).exists()

    open fun list(folder: String): List<String> = File(folder).list()?.toList().orEmpty()

    open fun env(name: String): String? = System.getenv(name)?.ifEmpty { null }

    open fun utcOffsetMinutes(): Int? =
        TimeZone.getDefault().getOffset(System.currentTimeMillis()) / 60_000
}

// Not Char.isDigit and the like: they know more than ASCII.
private fun Char.digit() = this in '0'..'9'

private fun Char.alnum() = digit() || this in 'a'..'z' || this in 'A'..'Z'

private fun Char.space() = this == ' ' || this in '\t'..'\r'

private fun String.lower() = lowercase(Locale.ROOT)

private fun String.strip() = trim { it.space() }

/** The catalog's types `token` and `version`. */
private fun String.checked(also: String, max: Int): String? =
    takeIf { it.length in 1..max && it[0].alnum() && it.all { c -> c.alnum() || c in also } }

private fun String.token() = checked("./:+_-", 128)

private fun String.version() = checked(".+~_-", 64)

/** Words of letters, digits, `.`, `+` and `-`; anything else is dropped. */
private fun words(s: String): List<String> =
    s.split(' ', '\t', '\n', '\u000B', '\u000C', '\r').map { word ->
        word.map { if (it == '_' || it == '/') '-' else it }
            .filter { it.alnum() || it in ".+-" }
            .joinToString("")
            .dropWhile { !it.alnum() }
            .dropLastWhile { !it.alnum() && it != '+' }
    }.filter { it.isNotEmpty() }

private fun join(words: List<String>): String? {
    val out = StringBuilder()
    for (w in words) {
        if (out.length + 1 + w.length > 128) break
        if (out.isNotEmpty()) out.append('-')
        out.append(w)
    }
    return out.toString().token()
}

/** Without (R), (TM) and other remarks in brackets: "Core(TM)2" is one word. */
private fun withoutBrackets(s: String): String {
    val out = StringBuilder()
    var i = 0
    while (i < s.length) {
        val end = if (s[i] == '(') s.indexOf(')', i) else -1
        if (end < 0) {
            out.append(s[i++])
            continue
        }
        if (s.substring(i + 1, end).lower() !in setOf("r", "tm", "c")) out.append(' ')
        i = end + 1
    }
    return out.toString()
}

private fun before(s: String, vararg marks: String): String =
    s.substring(0, marks.map { s.indexOf(it) }.filter { it >= 0 }.minOrNull() ?: s.length)

/** Puts [vendor] first, in this spelling, and drops what stood before it ("13th Gen Intel …"). */
private fun vendorFirst(words: List<String>, vendor: String): List<String> =
    listOf(vendor) + words.drop(words.indexOfFirst { it.lower() == vendor.lower() } + 1)

/** The value of [key] in os-release, which is written as in a shell. */
private fun osRelease(file: String, key: String): String? {
    val line = file.split('\n').lastOrNull { it.startsWith("$key=") } ?: return null // the last one counts
    val raw = line.substring(key.length + 1).strip()
    val value = StringBuilder()
    var quote: Char? = null
    var i = 0
    while (i < raw.length) {
        val c = raw[i++]
        when {
            if (quote != null) c == quote else c == '"' || c == '\'' -> quote = if (quote != null) null else c
            c == '\\' && quote != '\'' && i < raw.length -> value.append(raw[i++])
            else -> value.append(c)
        }
    }
    return value.toString()
}

/** The value of the first `key : value` line. */
private fun colon(file: String, key: String): String? =
    file.split('\n').firstOrNull { ':' in it && it.substringBefore(':').strip() == key }
        ?.substringAfter(':')?.strip()

private fun inFlatpak(c: Computer) = c.exists("/.flatpak-info")

/** The host's file: inside a Flatpak, /etc/os-release is the runtime's. */
private fun hostOs(c: Computer, key: String): String? =
    c.read(if (inFlatpak(c)) "/run/host/os-release" else "/etc/os-release")?.let { osRelease(it, key) }

private fun arch(): String = when (System.getProperty("os.arch")) {
    "amd64", "x86_64" -> "x86_64"
    "aarch64" -> "aarch64"
    "x86", "i386", "i686" -> "x86"
    "riscv64" -> "riscv64"
    else -> "other"
}

private fun desktop(c: Computer): String? {
    if (c.env("GAMESCOPE_WAYLAND_DISPLAY") != null) return "gamescope"
    return c.env("XDG_CURRENT_DESKTOP")?.substringAfterLast(':')?.lower()?.token() // such as ubuntu:GNOME
}

private fun sandbox(c: Computer): String = when {
    inFlatpak(c) -> "flatpak"
    c.env("SNAP") != null -> "snap"
    c.env("APPIMAGE") != null -> "appimage"
    else -> "none"
}

/** SMBIOS chassis types. A TV box says "desktop" or nothing, so `tv` is never given. */
private fun formFactor(c: Computer): String? = when (c.read("/sys/class/dmi/id/chassis_type")?.strip()) {
    "3", "4", "5", "6", "7", "13", "15", "16", "24", "35", "36" -> "desktop"
    "8", "9", "10", "14", "31", "32" -> "laptop"
    "11" -> "handheld"
    "30" -> "tablet"
    else -> null
}

private val placeholders = setOf(
    "", "system manufacturer", "system product name", "default string", "default", "oem", "o.e.m.",
    "not applicable", "not specified", "unknown", "invalid", "none", "n/a", "product name", "undefined",
)

/** What a board's maker left in place of a name. */
private fun isPlaceholder(s: String): Boolean =
    s.strip().lower().let { it in placeholders || it.startsWith("to be filled") }

/**
 * A serial number some makers, or an owner's own firmware, put where the name belongs: between
 * hyphens six or more digits alone, or eight or more characters with four or more digits. It also
 * catches a few real model codes; then the model says less, never more.
 */
private fun isSerial(word: String): Boolean = word.split('-').any { part ->
    val digits = part.count { it.digit() }
    (digits >= 6 && digits == part.length) || (digits >= 4 && part.length >= 8)
}

private fun deviceModel(c: Computer): String? {
    val vendor = c.read("/sys/class/dmi/id/sys_vendor")?.takeUnless(::isPlaceholder) ?: return null
    // Without "Inc." and the like; in one word, because the first word is the vendor.
    val first = words(vendor).firstOrNull()?.takeUnless(::isSerial) ?: return null
    val name = c.read("/sys/class/dmi/id/product_name")?.takeUnless(::isPlaceholder)?.let(::words)
    return join(listOf(first.replace("-", "")) + name?.takeIf { it.none(::isSerial) }.orEmpty())
}

private fun cpu(c: Computer): String? {
    val file = c.read("/proc/cpuinfo") ?: return null
    val name = colon(file, "model name") ?: return null
    val vendor = when (colon(file, "vendor_id")) {
        "AuthenticAMD" -> "AMD"
        "GenuineIntel" -> "Intel"
        else -> return null
    }
    val words = words(before(withoutBrackets(name), " @", " w/ ", " with ")).filterNot {
        val l = it.lower()
        l == "cpu" || l == "processor" || (l.length > 5 && l.endsWith("-core"))
    }
    return join(vendorFirst(words, vendor))
}

private fun cpuCores(c: Computer): Long? =
    c.read("/proc/cpuinfo")?.split('\n')?.count { it.substringBefore(':').strip() == "processor" }
        ?.takeIf { it > 0 }?.toLong()

/** MiB the system can use: a little less than what is installed. */
private fun ram(c: Computer): Long? {
    val total = c.read("/proc/meminfo")?.let { colon(it, "MemTotal") } ?: return null // "16072684 kB"
    val digits = total.takeWhile { it.digit() }
    if (digits.length !in 1..15 || total.drop(digits.length) != " kB") return null
    return digits.toLong() / 1024
}

/** The one vendor of all graphics cards; nothing when they differ or one is unknown. */
private fun gpuVendor(c: Computer): String? {
    // card0, not card0-DP-1 (a connector) or renderD128.
    val cards = c.list("/sys/class/drm").filter {
        it.length > 4 && it.startsWith("card") && it.drop(4).all { d -> d.digit() }
    }
    return cards.map {
        when (c.read("/sys/class/drm/$it/device/vendor")?.strip()) {
            "0x1002" -> "AMD"
            "0x10de" -> "NVIDIA"
            "0x8086" -> "Intel"
            else -> null
        }
    }.distinct().singleOrNull()
}

private fun gpuDriver(c: Computer): String? {
    if (gpuVendor(c) != "NVIDIA") return null
    val line = c.read("/proc/driver/nvidia/version")?.let { colon(it, "NVRM version") } ?: return null
    return words(line).firstOrNull { it[0].digit() && '.' in it && it.all { d -> d.digit() || d == '.' } }
        ?.let { "nvidia/$it".token() }
}

private fun timezone(c: Computer): String? {
    val offset = c.utcOffsetMinutes()?.takeIf { it in -1439..1439 } ?: return null
    val two = { n: Int -> n.toString().padStart(2, '0') }
    return "UTC${if (offset < 0) '-' else '+'}${two(abs(offset) / 60)}:${two(abs(offset) % 60)}"
}

/**
 * The GPU's name as the app's graphics code gives it (Vulkan's deviceName, OpenGL's renderer), in
 * the form `hw.gpu` takes: vendor first, words joined by `-`. Null when the vendor isn't known.
 */
fun gpuModel(name: String): String? {
    val words = words(before(withoutBrackets(name), "/PCIe", "/SSE2"))
    val lower = words.map { it.lower() }
    val vendor = when {
        "llvmpipe" in lower -> return "llvmpipe" // no GPU: Mesa draws on the CPU
        "nvidia" in lower || "geforce" in lower -> "NVIDIA"
        "amd" in lower || "radeon" in lower -> "AMD"
        "intel" in lower -> "Intel"
        else -> return null
    }
    return join(vendorFirst(words, vendor))
}

/** The named fields' values, each a String or a Long; ids it doesn't know are ignored. */
fun collect(fields: List<String>, computer: Computer = Computer()): Map<String, Any> {
    val out = sortedMapOf<String, Any>()
    for (id in fields) {
        val value: Any? = when (id) {
            "os.family" -> "linux"
            "os.arch" -> arch()
            "os.distro" -> hostOs(computer, "ID")?.token()
            "os.version" -> hostOs(computer, "VERSION_ID")?.version()
            "os.desktop" -> desktop(computer)
            "runtime.sandbox" -> sandbox(computer)
            "device.form_factor" -> formFactor(computer)
            "device.model" -> deviceModel(computer)
            "hw.cpu" -> cpu(computer)
            "hw.cpu_cores" -> cpuCores(computer)
            "hw.ram" -> ram(computer)
            "hw.gpu" -> gpuVendor(computer)
            "hw.gpu_driver" -> gpuDriver(computer)
            "locale.timezone" -> timezone(computer)
            else -> null
        }
        if (value != null) out[id] = value
    }
    return out
}

/** The values as a JSON object. Every text is a token, so nothing in it needs escaping. */
fun toJson(values: Map<String, Any>): String =
    values.entries.joinToString(",", "{", "}") { (id, v) -> "\"$id\":" + if (v is String) "\"$v\"" else "$v" }
