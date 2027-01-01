// SPDX-License-Identifier: MIT OR Apache-2.0
// icereport for Kotlin on the JVM, through JNA (5.12 or later), over the C ABI (include/icereport.h).
// Guide: docs/BINDINGS.md. What each call takes and gives is written beside its C function.
//
//   val icereport = Icereport.load()                      // throws when this build can't make reports
//   icereport.prepare(input, reportKey).use { draft -> show(draft.json()) }
//
// Close every handle (`use`): nothing else frees it. A closed handle refuses, it never crashes.
@file:Suppress("FunctionName")

package icereport

import com.sun.jna.IntegerType
import com.sun.jna.Library
import com.sun.jna.Memory
import com.sun.jna.Native
import com.sun.jna.NativeLibrary
import com.sun.jna.Pointer
import java.util.concurrent.locks.ReentrantReadWriteLock
import kotlin.concurrent.read
import kotlin.concurrent.write

/** Why a call failed: `{"errors":[{"code","path"}]}`, never with a value from a report. */
class IcereportException(val error: String) : Exception(error) {
    /**
     * A bug in icereport, not a refusal. This report is over: close its draft and plan, store the
     * ledger, and don't send anything again. Keys, ledger and connector go on. A plan refuses every
     * later call by itself. See "After API_INTERNAL" in docs/C-ABI.md.
     */
    val isInternal: Boolean get() = error.startsWith("""{"errors":[{"code":"API_INTERNAL"""")

    internal constructor(code: String, path: String) :
        this("""{"errors":[{"code":"$code","path":"/$path"}]}""")
}

internal class SizeT(value: Long) : IntegerType(Native.SIZE_T_SIZE, value, true) {
    constructor() : this(0)

    override fun toByte(): Byte = toInt().toByte()

    override fun toShort(): Short = toInt().toShort()
}

/**
 * Every function of icereport.h; tests/bindings/conformance.py compares the two. A returned
 * `char *` is a [Pointer], never a String: JNA would copy it and nobody would free it. `bool` is a
 * [Byte]: JNA reads a Boolean as four bytes, and C sets only one.
 */
internal interface Functions : Library {
    fun icereport_abi_version(): Int
    fun icereport_version(): Pointer
    fun icereport_last_error(): Pointer
    fun icereport_string_free(s: Pointer?)
    fun icereport_validate(request: Pointer?): Pointer?
    fun icereport_signals(switches: Pointer?): Pointer?
    fun icereport_prepare(input: Pointer?, key: Pointer?, keyLength: SizeT): Pointer?
    fun icereport_draft_free(draft: Pointer?)
    fun icereport_draft_json(draft: Pointer?): Pointer?
    fun icereport_draft_digest(draft: Pointer?): Pointer?
    fun icereport_draft_text(draft: Pointer?): Pointer?
    fun icereport_draft_notes(draft: Pointer?, strings: Pointer?): Pointer?
    fun icereport_connector_new(id: Pointer?, config: Pointer?): Pointer?
    fun icereport_connector_free(connector: Pointer?)
    fun icereport_connector_caps(connector: Pointer?, category: Pointer?): Pointer?
    fun icereport_notice(connector: Pointer?, input: Pointer?): Pointer?
    fun icereport_withdraw(connector: Pointer?, receipt: Pointer?): Pointer?
    fun icereport_keys_new(): Pointer?
    fun icereport_keys_add(keys: Pointer?, kid: Pointer?, key: Pointer?, keyLength: SizeT): Byte
    fun icereport_keys_free(keys: Pointer?)
    fun icereport_ledger_new(ledger: Pointer?): Pointer?
    fun icereport_ledger_free(ledger: Pointer?)
    fun icereport_ledger_json(ledger: Pointer?): Pointer?
    fun icereport_ledger_withdraw(ledger: Pointer?, nonce: Pointer?, now: Pointer?): Byte
    fun icereport_grant(ledger: Pointer?, keys: Pointer?, claims: Pointer?): Pointer?
    fun icereport_submit(
        draft: Pointer?,
        token: Pointer?,
        ledger: Pointer?,
        keys: Pointer?,
        context: Pointer?,
        connector: Pointer?,
    ): Pointer?
    fun icereport_plan_free(plan: Pointer?)
    fun icereport_plan_decision(plan: Pointer?): Pointer?
    fun icereport_plan_step(plan: Pointer?): Pointer?
    fun icereport_plan_respond(plan: Pointer?, status: Short, body: Pointer?): Pointer?
}

private fun Functions.failure() = IcereportException(icereport_last_error().getString(0, "UTF-8"))

/** Copies and frees a returned string. */
private fun Functions.take(p: Pointer?): String {
    if (p == null) throw failure()
    try {
        return p.getString(0, "UTF-8")
    } finally {
        icereport_string_free(p)
    }
}

/** The native copies of one call's arguments, wiped and freed after it. */
private class Arguments : AutoCloseable {
    private val all = mutableListOf<Memory>()

    fun bytes(value: ByteArray): Pointer = copy(value, 0)

    /** C would end the text at a NUL without a word, so it is refused. */
    fun text(name: String, value: ByteArray): Pointer {
        if (value.contains(0)) throw IcereportException("BINDING_NUL", name)
        return copy(value, 1)
    }

    /** Kotlin would write `?` for half a surrogate pair without a word, so it is refused too. */
    fun text(name: String, value: String): Pointer {
        val bytes = try {
            value.encodeToByteArray(throwOnInvalidSequence = true)
        } catch (_: CharacterCodingException) {
            throw IcereportException("API_UTF8", name)
        }
        return text(name, bytes)
    }

    fun optional(name: String, value: String?): Pointer? = value?.let { text(name, it) }

    private fun copy(value: ByteArray, zeros: Int): Pointer {
        // JNA refuses an empty block.
        val memory = Memory(maxOf(1L, value.size.toLong() + zeros))
        all += memory
        memory.clear()
        memory.write(0, value, 0, value.size)
        return memory
    }

    override fun close() = all.forEach {
        it.clear()
        it.close()
    }
}

private inline fun <T> arguments(call: Arguments.() -> T): T = Arguments().use(call)

/** A handle of the library. Any thread may use it; [close] waits for calls that are running. */
abstract class Handle internal constructor(
    internal val f: Functions,
    pointer: Pointer?,
    private val free: (Pointer) -> Unit,
) : AutoCloseable {
    private val lock = ReentrantReadWriteLock()
    private var pointer: Pointer? = pointer ?: throw f.failure()

    /** Runs a call with the pointer: NULL once closed, which the library refuses (`API_NULL`). */
    internal fun <T> borrow(call: (Pointer?) -> T): T = lock.read { call(pointer) }

    override fun close() = lock.write {
        pointer?.let(free)
        pointer = null
    }

    internal fun text(call: (Pointer?) -> Pointer?): String = borrow { f.take(call(it)) }
}

class Draft internal constructor(f: Functions, p: Pointer?) : Handle(f, p, f::icereport_draft_free) {
    fun json(): String = text(f::icereport_draft_json)

    fun digest(): String = text(f::icereport_draft_digest)

    fun text(): String = text(f::icereport_draft_text)

    fun notes(strings: String? = null): String =
        arguments { text { f.icereport_draft_notes(it, optional("strings", strings)) } }
}

class Connector internal constructor(f: Functions, p: Pointer?) :
    Handle(f, p, f::icereport_connector_free) {
    fun caps(category: String): String =
        arguments { text { f.icereport_connector_caps(it, text("category", category)) } }

    fun notice(input: String): String =
        arguments { text { f.icereport_notice(it, text("input", input)) } }

    fun withdraw(receipt: String): String =
        arguments { text { f.icereport_withdraw(it, text("receipt", receipt)) } }
}

class Keys internal constructor(f: Functions, p: Pointer?) : Handle(f, p, f::icereport_keys_free) {
    /** [key]: at least 32 bytes. Wipe your copy afterwards. */
    fun add(kid: String, key: ByteArray) = arguments {
        borrow {
            val size = SizeT(key.size.toLong())
            val added = f.icereport_keys_add(it, text("kid", kid), bytes(key), size)
            if (added == 0.toByte()) throw f.failure()
        }
    }
}

class Ledger internal constructor(f: Functions, p: Pointer?) : Handle(f, p, f::icereport_ledger_free) {
    fun json(): String = text(f::icereport_ledger_json)

    /** The consent token. */
    fun grant(keys: Keys, claims: String): String = arguments {
        val document = text("claims", claims)
        text { ledger -> keys.borrow { f.icereport_grant(ledger, it, document) } }
    }

    fun withdraw(nonce: String, now: String) = arguments {
        borrow {
            val done = f.icereport_ledger_withdraw(it, text("nonce", nonce), text("now", now))
            if (done == 0.toByte()) throw f.failure()
        }
    }
}

class Plan internal constructor(f: Functions, p: Pointer?) : Handle(f, p, f::icereport_plan_free) {
    fun decision(): String = text(f::icereport_plan_decision)

    fun step(): String = text(f::icereport_plan_step)

    /** [status] is the HTTP status; anything that can't be one is refused (`RESPONSE_STATUS`). */
    fun respond(status: Int, body: String? = null): String = arguments {
        val code = if (status in 0..999) status.toShort() else 0
        text { f.icereport_plan_respond(it, code, optional("body", body)) }
    }
}

class Icereport internal constructor(private val f: Functions) {
    init {
        if (f.icereport_abi_version() != ABI_VERSION) {
            throw IcereportException("BINDING_ABI", "icereport_abi_version")
        }
    }

    fun version(): String = f.icereport_version().getString(0, "UTF-8")

    fun validate(request: String): String =
        arguments { f.take(f.icereport_validate(text("request", request))) }

    fun signals(switches: String): String =
        arguments { f.take(f.icereport_signals(text("switches", switches))) }

    /**
     * [input] is the document in UTF-8. It holds raw text, so it is wiped, whatever the answer. A
     * String can't be wiped: write the document into bytes. [reportKey]: 32 random bytes, fresh
     * for every report.
     */
    fun prepare(input: ByteArray, reportKey: ByteArray): Draft = try {
        arguments {
            val size = SizeT(reportKey.size.toLong())
            Draft(f, f.icereport_prepare(text("input", input), bytes(reportKey), size))
        }
    } finally {
        input.fill(0)
    }

    fun connector(id: String, config: String): Connector =
        arguments { Connector(f, f.icereport_connector_new(text("id", id), text("config", config))) }

    fun keys(): Keys = Keys(f, f.icereport_keys_new())

    /** The stored ledger, or an empty one. Don't pass null when a stored one can't be read. */
    fun ledger(stored: String? = null): Ledger =
        arguments { Ledger(f, f.icereport_ledger_new(optional("ledger", stored))) }

    /**
     * The consent gate. Store the ledger afterwards, whatever the answer, before the plan's request
     * is executed.
     */
    fun submit(
        draft: Draft,
        token: String?,
        ledger: Ledger,
        keys: Keys,
        context: String,
        connector: Connector,
    ): Plan = arguments {
        val t = optional("token", token)
        val x = text("context", context)
        draft.borrow { d ->
            ledger.borrow { l ->
                keys.borrow { k ->
                    connector.borrow { c -> Plan(f, f.icereport_submit(d, t, l, k, x, c)) }
                }
            }
        }
    }

    companion object {
        const val ABI_VERSION = 1

        /** JNA unloads a library nobody refers to, and this one must stay. */
        private val loaded = mutableListOf<Functions>()

        /**
         * [name]: a file JNA finds in `jna.library.path` or the system's folders, or a full path.
         * Throws `BINDING_MISSING` when the library or one of its functions isn't there, and
         * `BINDING_ABI` for another ABI number.
         */
        fun load(name: String = "libicereport.so.1"): Icereport {
            val (library, functions) = try {
                NativeLibrary.getInstance(name) to Native.load(name, Functions::class.java)
            } catch (_: LinkageError) { // also when JNA itself can't start
                throw IcereportException("BINDING_MISSING", "icereport_abi_version")
            }
            synchronized(loaded) { loaded += functions }
            return bind(functions) { library.getFunction(it) }
        }

        /** [find] throws an UnsatisfiedLinkError for a function that isn't there. */
        internal fun bind(functions: Functions, find: (String) -> Unit): Icereport {
            fun need(function: String) = try {
                find(function)
            } catch (_: UnsatisfiedLinkError) {
                throw IcereportException("BINDING_MISSING", function)
            }
            // The number first: another ABI may lack functions, or have them with other arguments.
            need("icereport_abi_version")
            val icereport = Icereport(functions)
            Functions::class.java.declaredMethods.map { it.name }.sorted().forEach(::need)
            return icereport
        }
    }
}
