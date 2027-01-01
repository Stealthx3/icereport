// SPDX-License-Identifier: MIT OR Apache-2.0
// icereport for C++17, over the C ABI (icereport.h). Standard library only. Guide: docs/BINDINGS.md
//
// The library is loaded at run time, so an app starts without it:
//
//   void *so = dlopen("libicereport.so.1", RTLD_NOW | RTLD_LOCAL);
//   auto lib = icereport::Library::load([so](const char *name) { return so ? dlsym(so, name) : nullptr; });
//   if (!lib) { /* this build can't make reports */ }
//   auto draft = lib->prepare(std::move(input), report_key);
//
// Nothing here throws, except std::bad_alloc: every call gives a Result. Never dlclose the library.
#ifndef ICEREPORT_HPP
#define ICEREPORT_HPP

#include "icereport.h"

#include <array>
#include <cstdint>
#include <functional>
#include <initializer_list>
#include <memory>
#include <optional>
#include <string>
#include <type_traits>
#include <utility>

namespace icereport {

// For the calls that give only an error's text; Result::internal() for the others.
inline bool is_internal(const std::string &error) {
  return error.rfind("{\"errors\":[{\"code\":\"API_INTERNAL\"", 0) == 0;
}

// A value, or why there is none: `{"errors":[{"code","path"}]}`, never with a value from a report.
template <class T> class Result {
public:
  static Result ok(T value) {
    Result r;
    r.value_.emplace(std::move(value));
    return r;
  }
  static Result fail(std::string error) {
    Result r;
    r.error_ = std::move(error);
    return r;
  }
  explicit operator bool() const { return value_.has_value(); }
  // Only after the check above.
  T &operator*() { return *value_; }
  const T &operator*() const { return *value_; }
  T *operator->() { return &*value_; }
  const T *operator->() const { return &*value_; }
  const std::string &error() const { return error_; }
  // A bug in icereport, not a refusal. This report is over: let go of its draft and plan, store the
  // ledger, and don't send anything again. Keys, ledger and connector go on. A plan refuses every
  // later call by itself. See "After API_INTERNAL" in docs/C-ABI.md.
  bool internal() const { return is_internal(error_); }

private:
  Result() = default;
  std::optional<T> value_;
  std::string error_;
};

using Text = Result<std::string>;
using OptionalText = std::optional<std::string>;
using Key = std::array<std::uint8_t, 32>;

// Overwrites raw text, also in the unused part of its buffer, and empties it.
inline void wipe(std::string &s) {
  s.resize(s.capacity());
  volatile char *p = s.data();
  for (std::size_t i = 0; i < s.size(); ++i) p[i] = 0;
  s.clear();
}

namespace detail {

// Every function of icereport.h; tests/bindings/conformance.py compares the two.
#define ICEREPORT_FUNCTIONS(X)                                                                     \
  X(abi_version)                                                                                   \
  X(version)                                                                                       \
  X(last_error)                                                                                    \
  X(string_free)                                                                                   \
  X(validate)                                                                                      \
  X(signals)                                                                                       \
  X(prepare)                                                                                       \
  X(draft_free)                                                                                    \
  X(draft_json)                                                                                    \
  X(draft_digest)                                                                                  \
  X(draft_text)                                                                                    \
  X(draft_notes)                                                                                   \
  X(connector_new)                                                                                 \
  X(connector_free)                                                                                \
  X(connector_caps)                                                                                \
  X(notice)                                                                                        \
  X(withdraw)                                                                                      \
  X(keys_new)                                                                                      \
  X(keys_add)                                                                                      \
  X(keys_free)                                                                                     \
  X(ledger_new)                                                                                    \
  X(ledger_free)                                                                                   \
  X(ledger_json)                                                                                   \
  X(ledger_withdraw)                                                                               \
  X(grant)                                                                                         \
  X(submit)                                                                                        \
  X(plan_free)                                                                                     \
  X(plan_decision)                                                                                 \
  X(plan_step)                                                                                     \
  X(plan_respond)

struct Functions {
#define ICEREPORT_MEMBER(name) decltype(&::icereport_##name) name = nullptr;
  ICEREPORT_FUNCTIONS(ICEREPORT_MEMBER)
#undef ICEREPORT_MEMBER
};
using Table = std::shared_ptr<const Functions>;

inline std::string error(const char *code, const std::string &path) {
  return std::string("{\"errors\":[{\"code\":\"") + code + "\",\"path\":\"/" + path + "\"}]}";
}

// C would end the text at a NUL without a word, so it is refused. Empty: no argument has one.
inline std::string nul(std::initializer_list<std::pair<const char *, const std::string *>> in) {
  for (const auto &[name, text] : in)
    if (text && text->find('\0') != std::string::npos) return error("BINDING_NUL", name);
  return {};
}
inline const std::string *ptr(const OptionalText &s) { return s ? &*s : nullptr; }
inline const char *c_str(const OptionalText &s) { return s ? s->c_str() : nullptr; }

// Copies and frees a returned string.
inline Text text(const Functions &f, char *p) {
  if (!p) return Text::fail(f.last_error());
  std::unique_ptr<char, void (*)(char *)> owned(p, f.string_free);
  return Text::ok(p);
}

// A handle that frees itself. It can be moved, not copied.
template <class H, void (*Functions::*Free)(H *)> class Handle {
public:
  Handle(Table f, H *h) : h_(h, Deleter{std::move(f)}) {}

  static Result<Handle> made(const Table &f, H *h) {
    return h ? Result<Handle>::ok(Handle(f, h)) : Result<Handle>::fail(f->last_error());
  }
  H *get() const { return h_.get(); }
  const Functions &f() const { return *h_.get_deleter().f; }

private:
  struct Deleter {
    Table f;
    void operator()(H *h) const { ((*f).*Free)(h); }
  };
  std::unique_ptr<H, Deleter> h_;
};

template <class T, class H> Result<T> as(Result<H> r) {
  return r ? Result<T>::ok(T(std::move(*r))) : Result<T>::fail(r.error());
}

using DraftHandle = Handle<icereport_draft, &Functions::draft_free>;
using ConnectorHandle = Handle<icereport_connector, &Functions::connector_free>;
using KeysHandle = Handle<icereport_keys, &Functions::keys_free>;
using LedgerHandle = Handle<icereport_ledger, &Functions::ledger_free>;
using PlanHandle = Handle<icereport_plan, &Functions::plan_free>;

} // namespace detail

// What each call takes and gives is written beside its C function in icereport.h.

class Draft : public detail::DraftHandle {
public:
  explicit Draft(detail::DraftHandle h) : detail::DraftHandle(std::move(h)) {}
  Text json() const { return detail::text(f(), f().draft_json(get())); }
  Text digest() const { return detail::text(f(), f().draft_digest(get())); }
  Text text() const { return detail::text(f(), f().draft_text(get())); }
  Text notes(const OptionalText &strings = {}) const {
    if (auto e = detail::nul({{"strings", detail::ptr(strings)}}); !e.empty()) return Text::fail(e);
    return detail::text(f(), f().draft_notes(get(), detail::c_str(strings)));
  }
};

class Connector : public detail::ConnectorHandle {
public:
  explicit Connector(detail::ConnectorHandle h) : detail::ConnectorHandle(std::move(h)) {}
  Text caps(const std::string &category) const {
    if (auto e = detail::nul({{"category", &category}}); !e.empty()) return Text::fail(e);
    return detail::text(f(), f().connector_caps(get(), category.c_str()));
  }
  Text notice(const std::string &input) const {
    if (auto e = detail::nul({{"input", &input}}); !e.empty()) return Text::fail(e);
    return detail::text(f(), f().notice(get(), input.c_str()));
  }
  Text withdraw(const std::string &receipt) const {
    if (auto e = detail::nul({{"receipt", &receipt}}); !e.empty()) return Text::fail(e);
    return detail::text(f(), f().withdraw(get(), receipt.c_str()));
  }
};

class Keys : public detail::KeysHandle {
public:
  explicit Keys(detail::KeysHandle h) : detail::KeysHandle(std::move(h)) {}
  // Empty on success, else the error.
  std::string add(const std::string &kid, const Key &key) {
    if (auto e = detail::nul({{"kid", &kid}}); !e.empty()) return e;
    return f().keys_add(get(), kid.c_str(), key.data(), key.size()) ? "" : f().last_error();
  }
};

class Ledger : public detail::LedgerHandle {
public:
  explicit Ledger(detail::LedgerHandle h) : detail::LedgerHandle(std::move(h)) {}
  Text json() const { return detail::text(f(), f().ledger_json(get())); }
  // The consent token.
  Text grant(const Keys &keys, const std::string &claims) {
    if (auto e = detail::nul({{"claims", &claims}}); !e.empty()) return Text::fail(e);
    return detail::text(f(), f().grant(get(), keys.get(), claims.c_str()));
  }
  // Empty on success, else the error.
  std::string withdraw(const std::string &nonce, const std::string &now) {
    if (auto e = detail::nul({{"nonce", &nonce}, {"now", &now}}); !e.empty()) return e;
    return f().ledger_withdraw(get(), nonce.c_str(), now.c_str()) ? "" : f().last_error();
  }
};

class Plan : public detail::PlanHandle {
public:
  explicit Plan(detail::PlanHandle h) : detail::PlanHandle(std::move(h)) {}
  Text decision() const { return detail::text(f(), f().plan_decision(get())); }
  Text step() const { return detail::text(f(), f().plan_step(get())); }
  Text respond(std::uint16_t status, const OptionalText &body = {}) {
    if (auto e = detail::nul({{"body", detail::ptr(body)}}); !e.empty()) return Text::fail(e);
    return detail::text(f(), f().plan_respond(get(), status, detail::c_str(body)));
  }
};

class Library {
public:
  // `resolve` gives a function's address by name, or NULL: dlsym, usually. Refuses a library with
  // another ABI number (BINDING_ABI) or without one of the functions (BINDING_MISSING).
  static Result<Library> load(const std::function<void *(const char *)> &resolve) {
    if (!resolve)
      return Result<Library>::fail(detail::error("BINDING_MISSING", "icereport_abi_version"));
    auto f = std::make_shared<detail::Functions>();
    const char *missing = nullptr;
    auto find = [&](auto &function, const char *name) {
      function = reinterpret_cast<std::decay_t<decltype(function)>>(resolve(name));
      if (!function && !missing) missing = name;
    };
    // The number first: another ABI may lack functions, or have them with other arguments.
    find(f->abi_version, "icereport_abi_version");
    if (!missing && f->abi_version() != ICEREPORT_ABI_VERSION)
      return Result<Library>::fail(detail::error("BINDING_ABI", "icereport_abi_version"));
#define ICEREPORT_FIND(name) find(f->name, "icereport_" #name);
    ICEREPORT_FUNCTIONS(ICEREPORT_FIND)
#undef ICEREPORT_FIND
    if (missing) return Result<Library>::fail(detail::error("BINDING_MISSING", missing));
    return Result<Library>::ok(Library(std::move(f)));
  }

  std::string version() const { return f_->version(); }

  Text validate(const std::string &request) const {
    if (auto e = detail::nul({{"request", &request}}); !e.empty()) return Text::fail(e);
    return detail::text(*f_, f_->validate(request.c_str()));
  }
  Text signals(const std::string &switches) const {
    if (auto e = detail::nul({{"switches", &switches}}); !e.empty()) return Text::fail(e);
    return detail::text(*f_, f_->signals(switches.c_str()));
  }
  // `input` holds raw text, so it is wiped, whatever the answer. Copies the app made, such as its
  // JSON library's, are the app's to wipe. `report_key`: 32 random bytes, fresh for every report.
  Result<Draft> prepare(std::string &&input, const Key &report_key) const {
    std::string error = detail::nul({{"input", &input}});
    icereport_draft *draft = nullptr;
    if (error.empty())
      draft = f_->prepare(input.c_str(), report_key.data(), report_key.size());
    wipe(input);
    if (!error.empty()) return Result<Draft>::fail(std::move(error));
    return detail::as<Draft>(detail::DraftHandle::made(f_, draft));
  }
  Result<Connector> connector(const std::string &id, const std::string &config) const {
    if (auto e = detail::nul({{"id", &id}, {"config", &config}}); !e.empty())
      return Result<Connector>::fail(e);
    return detail::as<Connector>(
        detail::ConnectorHandle::made(f_, f_->connector_new(id.c_str(), config.c_str())));
  }
  Result<Keys> keys() const {
    return detail::as<Keys>(detail::KeysHandle::made(f_, f_->keys_new()));
  }
  // The stored ledger, or an empty one. Don't pass "nothing" when a stored one can't be read.
  Result<Ledger> ledger(const OptionalText &stored = {}) const {
    if (auto e = detail::nul({{"ledger", detail::ptr(stored)}}); !e.empty())
      return Result<Ledger>::fail(e);
    return detail::as<Ledger>(
        detail::LedgerHandle::made(f_, f_->ledger_new(detail::c_str(stored))));
  }
  // The consent gate. Store the ledger afterwards, whatever the answer, before the plan's request
  // is executed.
  Result<Plan> submit(const Draft &draft, const OptionalText &token, Ledger &ledger,
                      const Keys &keys, const std::string &context,
                      const Connector &connector) const {
    if (auto e = detail::nul({{"token", detail::ptr(token)}, {"context", &context}}); !e.empty())
      return Result<Plan>::fail(e);
    return detail::as<Plan>(detail::PlanHandle::made(
        f_, f_->submit(draft.get(), detail::c_str(token), ledger.get(), keys.get(),
                       context.c_str(), connector.get())));
  }

private:
  explicit Library(detail::Table f) : f_(std::move(f)) {}
  detail::Table f_;
};

#undef ICEREPORT_FUNCTIONS
} // namespace icereport

#endif // ICEREPORT_HPP
