// SPDX-License-Identifier: MIT OR Apache-2.0
// Drives icereport.hpp and icereport_platform.hpp for conformance.py, one call after the other.
//
//   runner path/to/libicereport.so
//
// A call is a line "name argument-count", then each argument as a line with its length (-1: none)
// and its bytes. The answer is a line "ok length" or "error length", and the bytes.
#include "icereport.hpp"
#include "icereport_platform.hpp"

#include <cstdio>
#include <dlfcn.h>
#include <iostream>
#include <set>
#include <vector>

using namespace icereport;
namespace fs = icereport::platform;

static std::uint32_t another_abi() { return ICEREPORT_ABI_VERSION + 1; }

static char *broken_validate(const char *) { return nullptr; }
static const char *internal_error() {
  return "{\"errors\":[{\"code\":\"API_INTERNAL\",\"path\":\"\"}]}";
}

static Key key_from_hex(const std::string &hex) {
  Key key{};
  for (std::size_t i = 0; i < key.size() && 2 * i + 1 < hex.size(); ++i)
    key[i] = static_cast<std::uint8_t>(std::stoi(hex.substr(2 * i, 2), nullptr, 16));
  return key;
}

// A pretend computer: a folder, variables and a time zone. It notes what was opened.
struct Pretend : fs::System {
  std::string root;
  std::map<std::string, std::string> variables;
  std::optional<int> offset;
  mutable std::set<std::string> opened;

  fs::Maybe read(const std::string &path) const override {
    opened.insert(path);
    return System::read(root + path);
  }
  bool exists(const std::string &path) const override {
    opened.insert(path);
    return System::exists(root + path);
  }
  std::vector<std::string> list(const std::string &path) const override {
    opened.insert(path);
    return System::list(root + path);
  }
  fs::Maybe env(const char *name) const override {
    opened.insert(std::string("$") + name);
    auto at = variables.find(name);
    return at == variables.end() || at->second.empty() ? fs::Maybe() : at->second;
  }
  std::optional<int> utc_offset_minutes() const override {
    opened.insert("time zone");
    return offset;
  }
};

static std::vector<std::string> split(const std::string &s) {
  return s.empty() ? std::vector<std::string>() : fs::detail::lines(s);
}

int main(int argc, char **argv) {
  if (argc != 2) return 2;
  void *so = dlopen(argv[1], RTLD_NOW | RTLD_LOCAL);
  if (!so) {
    std::cerr << dlerror() << '\n';
    return 2;
  }
  auto loaded = Library::load([so](const char *name) { return dlsym(so, name); });
  if (!loaded) {
    std::cerr << loaded.error() << '\n';
    return 2;
  }
  Library &lib = *loaded;
  std::optional<Draft> draft;
  std::optional<Connector> connector;
  std::optional<Keys> keys;
  std::optional<Ledger> ledger;
  std::optional<Plan> plan;

  // A new handle replaces the old one, which frees itself.
  auto keep = [](auto &slot, auto made) {
    if (!made) return Text::fail(made.error());
    slot.emplace(std::move(*made));
    return Text::ok("");
  };
  auto done = [](std::string error) {
    return error.empty() ? Text::ok("") : Text::fail(std::move(error));
  };

  std::string line;
  while (std::getline(std::cin, line)) {
    const std::size_t space = line.find(' ');
    const std::string call = line.substr(0, space);
    std::vector<OptionalText> args(std::stoul(line.substr(space + 1)));
    for (OptionalText &arg : args) {
      std::getline(std::cin, line);
      const long size = std::stol(line);
      if (size < 0) continue;
      arg.emplace(static_cast<std::size_t>(size), '\0');
      std::cin.read(arg->data(), size);
    }
    auto arg = [&](std::size_t i) -> std::string & { return args.at(i).value(); };

    Text answer = Text::fail("no such call: " + call);
    if (call == "validate") answer = lib.validate(arg(0));
    else if (call == "signals") answer = lib.signals(arg(0));
    else if (call == "version") answer = Text::ok(lib.version());
    else if (call == "prepare") {
      answer = keep(draft, lib.prepare(std::move(arg(0)), key_from_hex(arg(1))));
      // The raw text is gone, also from the buffer's unused part.
      arg(0).resize(arg(0).capacity());
      if (arg(0).find_first_not_of('\0') != std::string::npos) answer = Text::fail("not wiped");
    } else if (call == "draft_json") answer = draft.value().json();
    else if (call == "draft_digest") answer = draft.value().digest();
    else if (call == "draft_text") answer = draft.value().text();
    else if (call == "draft_notes") answer = draft.value().notes(args.at(0));
    else if (call == "connector") answer = keep(connector, lib.connector(arg(0), arg(1)));
    else if (call == "caps") answer = connector.value().caps(arg(0));
    else if (call == "notice") answer = connector.value().notice(arg(0));
    else if (call == "withdraw") answer = connector.value().withdraw(arg(0));
    else if (call == "keys") answer = keep(keys, lib.keys());
    else if (call == "keys_add") answer = done(keys.value().add(arg(0), key_from_hex(arg(1))));
    else if (call == "ledger") answer = keep(ledger, lib.ledger(args.at(0)));
    else if (call == "ledger_json") answer = ledger.value().json();
    else if (call == "ledger_withdraw") answer = done(ledger.value().withdraw(arg(0), arg(1)));
    else if (call == "grant") answer = ledger.value().grant(keys.value(), arg(0));
    else if (call == "submit")
      answer = keep(plan, lib.submit(draft.value(), args.at(0), ledger.value(), keys.value(),
                                     arg(1), connector.value()));
    else if (call == "decision") answer = plan.value().decision();
    else if (call == "step") answer = plan.value().step();
    else if (call == "respond")
      answer = plan.value().respond(static_cast<std::uint16_t>(std::stoi(arg(0))), args.at(1));
    else if (call == "load_another_abi" || call == "load_without") {
      // A library with another number, or without the named function.
      const bool abi = call == "load_another_abi";
      auto other = Library::load([&](const char *name) -> void * {
        if (abi && std::string(name) == "icereport_abi_version")
          return reinterpret_cast<void *>(&another_abi);
        return !abi && arg(0) == name ? nullptr : dlsym(so, name);
      });
      answer = other ? Text::ok("loaded") : Text::fail(other.error());
    } else if (call == "is_internal") { // the answer of a library with a bug, and a refusal
      auto broken = Library::load([&](const char *name) -> void * {
        const std::string n = name;
        if (n == "icereport_validate") return reinterpret_cast<void *>(&broken_validate);
        if (n == "icereport_last_error") return reinterpret_cast<void *>(&internal_error);
        return dlsym(so, name);
      });
      answer = Text::ok(broken->validate("{}").internal() ? "yes" : "no");
      if (lib.validate("{}").internal()) answer = Text::ok("also a refusal");
    } else if (call == "own") { // what only this language can get wrong
      auto empty = Library::load(nullptr);
      const bool refused = !empty && empty.error().find("BINDING_MISSING") != std::string::npos;
      answer = Text::ok(refused ? "ok" : "an empty resolve");
    } else if (call == "collect") { // folder, fields, variables, UTC offset in minutes
      Pretend system;
      system.root = arg(0);
      for (const std::string &v : split(arg(2)))
        system.variables[v.substr(0, v.find('='))] = v.substr(v.find('=') + 1);
      if (args.at(3)) system.offset = std::stoi(arg(3));
      std::string out = fs::to_json(fs::collect(split(arg(1)), system));
      for (const std::string &path : system.opened) out += '\n' + path;
      answer = Text::ok(out);
    } else if (call == "collect_here") answer = Text::ok(fs::to_json(fs::collect(split(arg(0)))));
    else if (call == "gpu_model") answer = Text::ok(fs::gpu_model(arg(0)).value_or(""));

    const std::string &text = answer ? *answer : answer.error();
    std::cout << (answer ? "ok " : "error ") << text.size() << '\n' << text << std::flush;
  }
}
