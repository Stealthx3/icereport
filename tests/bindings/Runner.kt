// SPDX-License-Identifier: MIT OR Apache-2.0
// Drives Icereport.kt and IcereportPlatform.kt for conformance.py, as runner.cpp does for C++ (the
// calls are described there).
package icereport

import com.sun.jna.Pointer
import icereport.platform.Computer
import icereport.platform.collect
import icereport.platform.gpuModel
import icereport.platform.toJson
import java.io.DataInputStream
import java.lang.reflect.InvocationTargetException
import java.lang.reflect.Proxy
import java.util.TreeSet
import kotlin.system.exitProcess

/** A pretend computer: a folder, variables and a time zone. It notes what was opened. */
private class Pretend(val root: String, val variables: Map<String, String>, val offset: Int?) : Computer() {
    val opened = TreeSet<String>()

    override fun read(path: String) = super.read(root + path).also { opened += path }

    override fun exists(path: String) = super.exists(root + path).also { opened += path }

    override fun list(folder: String) = super.list(root + folder).also { opened += folder }

    override fun env(name: String) = variables[name]?.ifEmpty { null }.also { opened += "$$name" }

    override fun utcOffsetMinutes() = offset.also { opened += "time zone" }
}

/** What the library gave out and didn't get back. JNA hides it from the address sanitizer. */
private val open = mutableSetOf<Pointer>()

private fun counted(real: Functions): Functions = Proxy.newProxyInstance(
    Functions::class.java.classLoader,
    arrayOf(Functions::class.java),
) { _, method, args ->
    val name = method.name
    if (name.endsWith("_free")) (args[0] as Pointer?)?.let { check(open.remove(it)) { "freed twice: $name" } }
    val result = try {
        method.invoke(real, *(args ?: emptyArray()))
    } catch (e: InvocationTargetException) {
        throw e.targetException
    }
    if (result is Pointer && name != "icereport_version" && name != "icereport_last_error") open += result
    result
} as Functions

private fun hex(s: String) = ByteArray(s.length / 2) { s.substring(2 * it, 2 * it + 2).toInt(16).toByte() }

private fun refusal(call: () -> Unit): String = try {
    call()
    "not refused"
} catch (e: IcereportException) {
    e.error
}

/** What only this language can get wrong. */
private fun own(lib: Icereport): String {
    val keys = lib.keys()
    keys.close()
    keys.close()
    return when {
        "API_NULL" !in refusal { keys.add("host-1", ByteArray(32) { 7 }) } -> "a closed handle"
        "API_UTF8" !in refusal { lib.validate("\"\uD83D\"") } -> "half a character"
        "BINDING_MISSING" !in refusal { Icereport.load("libicereport-missing.so.1") } -> "no library"
        "API_INPUT" !in refusal { lib.prepare("{}".toByteArray(), ByteArray(0)).close() } -> "an empty key"
        else -> "ok"
    }
}

fun main(argv: Array<String>) {
    Icereport.load(argv[0]) // as an app does
    val real = com.sun.jna.Native.load(argv[0], Functions::class.java)
    val library = com.sun.jna.NativeLibrary.getInstance(argv[0])
    val lib = Icereport.bind(counted(real)) { library.getFunction(it) }

    val handles = mutableMapOf<String, Handle>()
    fun keep(name: String, handle: Handle): String {
        handles.put(name, handle)?.close()
        return ""
    }
    val draft = { handles.getValue("draft") as Draft }
    val connector = { handles.getValue("connector") as Connector }
    val keys = { handles.getValue("keys") as Keys }
    val ledger = { handles.getValue("ledger") as Ledger }
    val plan = { handles.getValue("plan") as Plan }

    val input = DataInputStream(System.`in`.buffered())
    fun line(): String? {
        val out = StringBuilder()
        while (true) {
            val c = input.read()
            if (c < 0) return null
            if (c == '\n'.code) return out.toString()
            out.append(c.toChar())
        }
    }
    while (true) {
        val (call, count) = (line() ?: break).split(' ')
        val raw = List(count.toInt()) {
            line()!!.toInt().takeIf { it >= 0 }?.let { size -> ByteArray(size).also(input::readFully) }
        }
        val args = raw.map { it?.toString(Charsets.UTF_8) }
        fun arg(i: Int) = args[i]!!
        var ok = true
        val answer = try {
            when (call) {
                "validate" -> lib.validate(arg(0))
                "signals" -> lib.signals(arg(0))
                "version" -> lib.version()
                "prepare" -> try {
                    keep("draft", lib.prepare(raw[0]!!, hex(arg(1))))
                } finally {
                    check(raw[0]!!.all { it == 0.toByte() }) { "not wiped" }
                }
                "draft_json" -> draft().json()
                "draft_digest" -> draft().digest()
                "draft_text" -> draft().text()
                "draft_notes" -> draft().notes(args[0])
                "connector" -> keep("connector", lib.connector(arg(0), arg(1)))
                "caps" -> connector().caps(arg(0))
                "notice" -> connector().notice(arg(0))
                "withdraw" -> connector().withdraw(arg(0))
                "keys" -> keep("keys", lib.keys())
                "keys_add" -> keys().add(arg(0), hex(arg(1))).let { "" }
                "ledger" -> keep("ledger", lib.ledger(args[0]))
                "ledger_json" -> ledger().json()
                "ledger_withdraw" -> ledger().withdraw(arg(0), arg(1)).let { "" }
                "grant" -> ledger().grant(keys(), arg(0))
                "submit" -> keep("plan", lib.submit(draft(), args[0], ledger(), keys(), arg(1), connector()))
                "decision" -> plan().decision()
                "step" -> plan().step()
                "respond" -> plan().respond(arg(0).toInt(), args[1])
                "load_another_abi" -> {
                    val other = object : Functions by real {
                        override fun icereport_abi_version() = Icereport.ABI_VERSION + 1
                    }
                    Icereport.bind(other) {}.let { "loaded" }
                }
                "load_without" ->
                    Icereport.bind(real) { if (it == arg(0)) throw UnsatisfiedLinkError() }.let { "loaded" }
                "is_internal" -> { // the answer of a library with a bug, and a refusal
                    val text = """{"errors":[{"code":"API_INTERNAL","path":""}]}""".toByteArray() + 0
                    val memory = com.sun.jna.Memory(text.size.toLong()).apply { write(0, text, 0, text.size) }
                    val broken = object : Functions by real {
                        override fun icereport_validate(request: Pointer?): Pointer? = null

                        override fun icereport_last_error(): Pointer = memory
                    }
                    fun internal(l: Icereport) = try {
                        l.validate("{}").let { false }
                    } catch (e: IcereportException) {
                        e.isInternal
                    }
                    if (internal(lib)) "also a refusal" else if (internal(Icereport(broken))) "yes" else "no"
                }
                "own" -> own(lib)
                "collect" -> { // folder, fields, variables, UTC offset in minutes
                    val variables = arg(2).lines().filter { it.isNotEmpty() }
                        .associate { it.substringBefore('=') to it.substringAfter('=') }
                    val computer = Pretend(arg(0), variables, args[3]?.toInt())
                    (listOf(toJson(collect(arg(1).lines(), computer))) + computer.opened).joinToString("\n")
                }
                "collect_here" -> toJson(collect(arg(0).lines()))
                "gpu_model" -> gpuModel(arg(0)).orEmpty()
                else -> error("no such call: $call")
            }
        } catch (e: IcereportException) {
            ok = false
            e.error
        }
        val bytes = answer.toByteArray()
        System.out.write("${if (ok) "ok" else "error"} ${bytes.size}\n".toByteArray())
        System.out.write(bytes)
        System.out.flush()
    }
    handles.values.forEach { it.close() }
    if (open.isNotEmpty()) {
        System.err.println("${open.size} strings or handles were never freed")
        exitProcess(1)
    }
}
