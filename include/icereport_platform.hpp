// SPDX-License-Identifier: MIT OR Apache-2.0
// Collects icereport's `source: platform` fields on Linux, for C++17. Rules: docs/BINDINGS.md
//
//   auto values = icereport::platform::collect({"os.family", "hw.cpu"});
//
// It reads only what the named fields need, when it is called, and starts no program. What it can't
// read or doesn't know for certain is left out. The app adds what only it knows: the GPU's name
// (gpu_model), its driver, the displays, the interface language.
//
// The Kotlin collector is its twin: both must pass tests/bindings/collect.json.
#ifndef ICEREPORT_PLATFORM_HPP
#define ICEREPORT_PLATFORM_HPP

#include <algorithm>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <ctime>
#include <filesystem>
#include <fstream>
#include <initializer_list>
#include <map>
#include <optional>
#include <set>
#include <string>
#include <system_error>
#include <utility>
#include <variant>
#include <vector>

namespace icereport::platform {

using Value = std::variant<std::string, std::int64_t>;
using Values = std::map<std::string, Value>;
using Maybe = std::optional<std::string>;

// Everything the collector can touch. Tests replace it.
class System {
public:
  virtual ~System() = default;
  virtual Maybe read(const std::string &path) const {
    std::ifstream in(path, std::ios::binary);
    std::string out;
    char buffer[4096];
    // /proc/cpuinfo has about 1.5 kB per core.
    while (out.size() < (4u << 20) && (in.read(buffer, sizeof buffer) || in.gcount() > 0))
      out.append(buffer, static_cast<std::size_t>(in.gcount()));
    if (out.empty()) return {};
    return out;
  }
  virtual bool exists(const std::string &path) const {
    std::error_code error;
    return std::filesystem::exists(path, error);
  }
  virtual std::vector<std::string> list(const std::string &folder) const {
    std::vector<std::string> names;
    std::error_code error;
    std::filesystem::directory_iterator at(folder, error), end;
    for (; !error && at != end; at.increment(error)) names.push_back(at->path().filename().string());
    return names;
  }
  virtual Maybe env(const char *name) const {
    const char *value = std::getenv(name);
    if (!value || !*value) return {};
    return std::string(value);
  }
  virtual std::optional<int> utc_offset_minutes() const {
    std::time_t now = std::time(nullptr);
    std::tm local{};
    if (!localtime_r(&now, &local)) return {};
    return static_cast<int>(local.tm_gmtoff / 60);
  }
};

namespace detail {

// Not <cctype>: its answers depend on the app's locale.
inline bool is_digit(char c) { return c >= '0' && c <= '9'; }
inline bool is_space(char c) { return c == ' ' || (c >= '\t' && c <= '\r'); }
inline char lower(char c) { return c >= 'A' && c <= 'Z' ? static_cast<char>(c + 32) : c; }
inline bool is_alnum(char c) { return is_digit(c) || (lower(c) >= 'a' && lower(c) <= 'z'); }
inline std::string lower(std::string s) {
  for (char &c : s) c = lower(c);
  return s;
}
inline std::string trim(const std::string &s) {
  std::size_t a = 0, b = s.size();
  while (a < b && is_space(s[a])) ++a;
  while (b > a && is_space(s[b - 1])) --b;
  return s.substr(a, b - a);
}

// The catalog's types `token` and `version`.
inline Maybe checked(const std::string &s, const char *also, std::size_t max) {
  if (s.empty() || s.size() > max || !is_alnum(s[0])) return {};
  const std::string more(also);
  for (char c : s)
    if (!is_alnum(c) && more.find(c) == std::string::npos) return {};
  return s;
}
inline Maybe token(const std::string &s) { return checked(s, "./:+_-", 128); }
inline Maybe version(const std::string &s) { return checked(s, ".+~_-", 64); }

inline std::vector<std::string> lines(const std::string &s) {
  std::vector<std::string> out;
  for (std::size_t at = 0; at < s.size();) {
    std::size_t end = std::min(s.find('\n', at), s.size());
    out.push_back(s.substr(at, end - at));
    at = end + 1;
  }
  return out;
}

// Words of letters, digits, `.`, `+` and `-`; anything else is dropped.
inline std::vector<std::string> words(const std::string &s) {
  std::vector<std::string> out;
  std::string word;
  auto end = [&] {
    std::size_t a = 0, b = word.size();
    while (a < b && !is_alnum(word[a])) ++a;
    while (b > a && !is_alnum(word[b - 1]) && word[b - 1] != '+') --b;
    if (b > a) out.push_back(word.substr(a, b - a));
    word.clear();
  };
  for (char c : s) {
    if (is_space(c)) end();
    else if (c == '_' || c == '/') word += '-';
    else if (is_alnum(c) || c == '.' || c == '+' || c == '-') word += c;
  }
  end();
  return out;
}

inline Maybe join(const std::vector<std::string> &words) {
  std::string out;
  for (const std::string &w : words) {
    if (out.size() + 1 + w.size() > 128) break;
    if (!out.empty()) out += '-';
    out += w;
  }
  return token(out);
}

// Without (R), (TM) and other remarks in brackets: "Core(TM)2" is one word.
inline std::string without_brackets(const std::string &s) {
  std::string out;
  for (std::size_t i = 0; i < s.size(); ++i) {
    std::size_t end = s[i] == '(' ? s.find(')', i) : std::string::npos;
    if (end == std::string::npos) {
      out += s[i];
      continue;
    }
    const std::string inside = lower(s.substr(i + 1, end - i - 1));
    if (inside != "r" && inside != "tm" && inside != "c") out += ' ';
    i = end;
  }
  return out;
}

inline std::string before(const std::string &s, std::initializer_list<const char *> marks) {
  std::size_t end = s.size();
  for (const char *m : marks) end = std::min(end, s.find(m));
  return s.substr(0, end);
}

// Puts `vendor` first, in this spelling, and drops what stood before it ("13th Gen Intel …").
inline void vendor_first(std::vector<std::string> &w, const std::string &vendor) {
  auto at = std::find_if(w.begin(), w.end(),
                         [&](const std::string &x) { return lower(x) == lower(vendor); });
  if (at != w.end()) w.erase(w.begin(), at + 1);
  w.insert(w.begin(), vendor);
}

// The value of `key` in os-release, which is written as in a shell.
inline Maybe os_release(const std::string &file, const std::string &key) {
  Maybe found;
  for (const std::string &line : lines(file)) {
    if (line.compare(0, key.size() + 1, key + "=") != 0) continue;
    const std::string raw = trim(line.substr(key.size() + 1));
    std::string value;
    char quote = 0;
    for (std::size_t i = 0; i < raw.size(); ++i) {
      if (quote ? raw[i] == quote : raw[i] == '"' || raw[i] == '\'') quote = quote ? 0 : raw[i];
      else if (raw[i] == '\\' && quote != '\'' && i + 1 < raw.size()) value += raw[++i];
      else value += raw[i];
    }
    found = value; // the last one counts
  }
  return found;
}

// The value of the first `key : value` line.
inline Maybe colon(const std::string &file, const std::string &key) {
  for (const std::string &line : lines(file)) {
    std::size_t at = line.find(':');
    if (at != std::string::npos && trim(line.substr(0, at)) == key) return trim(line.substr(at + 1));
  }
  return {};
}

inline bool in_flatpak(const System &s) { return s.exists("/.flatpak-info"); }

// The host's file: inside a Flatpak, /etc/os-release is the runtime's.
inline Maybe host_os(const System &s, const char *key) {
  Maybe file = s.read(in_flatpak(s) ? "/run/host/os-release" : "/etc/os-release");
  return file ? os_release(*file, key) : Maybe();
}

inline Maybe arch() {
#if defined(__x86_64__)
  return "x86_64";
#elif defined(__aarch64__)
  return "aarch64";
#elif defined(__i386__)
  return "x86";
#elif defined(__arm__) && __ARM_ARCH == 7
  return "armv7";
#elif defined(__riscv) && __riscv_xlen == 64
  return "riscv64";
#else
  return "other";
#endif
}

inline Maybe desktop(const System &s) {
  if (s.env("GAMESCOPE_WAYLAND_DISPLAY")) return "gamescope";
  Maybe all = s.env("XDG_CURRENT_DESKTOP"); // such as ubuntu:GNOME
  if (!all) return {};
  return token(lower(all->substr(all->rfind(':') + 1)));
}

inline Maybe sandbox(const System &s) {
  if (in_flatpak(s)) return "flatpak";
  if (s.env("SNAP")) return "snap";
  if (s.env("APPIMAGE")) return "appimage";
  return "none";
}

// SMBIOS chassis types. A TV box says "desktop" or nothing, so `tv` is never given.
inline Maybe form_factor(const System &s) {
  Maybe type = s.read("/sys/class/dmi/id/chassis_type");
  if (!type) return {};
  const std::string t = trim(*type);
  auto any = [&](std::initializer_list<const char *> codes) {
    return std::any_of(codes.begin(), codes.end(), [&](const char *c) { return t == c; });
  };
  if (any({"3", "4", "5", "6", "7", "13", "15", "16", "24", "35", "36"})) return "desktop";
  if (any({"8", "9", "10", "14", "31", "32"})) return "laptop";
  if (any({"11"})) return "handheld";
  if (any({"30"})) return "tablet";
  return {};
}

// What a board's maker left in place of a name.
inline bool is_placeholder(const std::string &s) {
  static const std::set<std::string> known = {
      "",        "system manufacturer", "system product name", "default string", "default",
      "oem",     "o.e.m.",              "not applicable",      "not specified",  "unknown",
      "invalid", "none",                "n/a",                 "product name",   "undefined"};
  const std::string t = lower(trim(s));
  return known.count(t) > 0 || t.rfind("to be filled", 0) == 0;
}

// A serial number some makers, or an owner's own firmware, put where the name belongs: between
// hyphens six or more digits alone, or eight or more characters with four or more digits. It also
// catches a few real model codes; then the model says less, never more.
inline bool is_serial(const std::string &word) {
  std::size_t length = 0, digits = 0;
  for (std::size_t i = 0; i <= word.size(); ++i) {
    if (i < word.size() && word[i] != '-') {
      ++length;
      if (is_digit(word[i])) ++digits;
      continue;
    }
    if ((digits >= 6 && digits == length) || (digits >= 4 && length >= 8)) return true;
    length = digits = 0;
  }
  return false;
}

inline Maybe device_model(const System &s) {
  Maybe vendor = s.read("/sys/class/dmi/id/sys_vendor");
  if (!vendor || is_placeholder(*vendor)) return {};
  std::vector<std::string> w = words(*vendor);
  if (w.empty() || is_serial(w[0])) return {};
  w.resize(1); // without "Inc." and the like; in one word, because the first word is the vendor
  w[0].erase(std::remove(w[0].begin(), w[0].end(), '-'), w[0].end());
  Maybe product = s.read("/sys/class/dmi/id/product_name");
  if (product && !is_placeholder(*product)) {
    std::vector<std::string> name = words(*product);
    if (std::none_of(name.begin(), name.end(), is_serial)) w.insert(w.end(), name.begin(), name.end());
  }
  return join(w);
}

inline Maybe cpu(const System &s) {
  Maybe file = s.read("/proc/cpuinfo");
  if (!file) return {};
  Maybe id = colon(*file, "vendor_id"), name = colon(*file, "model name");
  if (!id || !name) return {};
  std::string vendor;
  if (*id == "AuthenticAMD") vendor = "AMD";
  else if (*id == "GenuineIntel") vendor = "Intel";
  else return {};
  std::vector<std::string> w = words(before(without_brackets(*name), {" @", " w/ ", " with "}));
  w.erase(std::remove_if(w.begin(), w.end(),
                         [](const std::string &x) {
                           const std::string l = lower(x);
                           return l == "cpu" || l == "processor" ||
                                  (l.size() > 5 && l.compare(l.size() - 5, 5, "-core") == 0);
                         }),
          w.end());
  vendor_first(w, vendor);
  return join(w);
}

inline std::optional<std::int64_t> cpu_cores(const System &s) {
  Maybe file = s.read("/proc/cpuinfo");
  if (!file) return {};
  std::int64_t n = 0;
  for (const std::string &line : lines(*file))
    if (trim(line.substr(0, line.find(':'))) == "processor") ++n;
  if (n == 0) return {};
  return n;
}

// MiB the system can use: a little less than what is installed.
inline std::optional<std::int64_t> ram(const System &s) {
  Maybe file = s.read("/proc/meminfo");
  Maybe total = file ? colon(*file, "MemTotal") : Maybe(); // such as "16072684 kB"
  if (!total) return {};
  std::int64_t kb = 0;
  std::size_t i = 0;
  for (; i < total->size() && i < 15 && is_digit((*total)[i]); ++i) kb = kb * 10 + ((*total)[i] - '0');
  if (i == 0 || total->substr(i) != " kB") return {};
  return kb / 1024;
}

// The one vendor of all graphics cards; nothing when they differ or one is unknown.
inline Maybe gpu_vendor(const System &s) {
  Maybe found;
  for (const std::string &name : s.list("/sys/class/drm")) {
    // card0, not card0-DP-1 (a connector) or renderD128.
    if (name.size() < 5 || name.compare(0, 4, "card") != 0 ||
        !std::all_of(name.begin() + 4, name.end(), is_digit))
      continue;
    Maybe id = s.read("/sys/class/drm/" + name + "/device/vendor");
    const std::string v = id ? trim(*id) : "";
    Maybe vendor;
    if (v == "0x1002") vendor = "AMD";
    else if (v == "0x10de") vendor = "NVIDIA";
    else if (v == "0x8086") vendor = "Intel";
    if (!vendor || (found && *found != *vendor)) return {};
    found = vendor;
  }
  return found;
}

inline Maybe gpu_driver(const System &s) {
  Maybe vendor = gpu_vendor(s);
  if (!vendor || *vendor != "NVIDIA") return {};
  Maybe file = s.read("/proc/driver/nvidia/version");
  Maybe line = file ? colon(*file, "NVRM version") : Maybe();
  if (!line) return {};
  for (const std::string &w : words(*line))
    if (is_digit(w[0]) && w.find('.') != std::string::npos &&
        std::all_of(w.begin(), w.end(), [](char c) { return is_digit(c) || c == '.'; }))
      return token("nvidia/" + w);
  return {};
}

inline Maybe timezone(const System &s) {
  std::optional<int> offset = s.utc_offset_minutes();
  if (!offset || *offset <= -1440 || *offset >= 1440) return {};
  const int minutes = std::abs(*offset);
  char out[16];
  std::snprintf(out, sizeof out, "UTC%c%02d:%02d", *offset < 0 ? '-' : '+', minutes / 60,
                minutes % 60);
  return std::string(out);
}

} // namespace detail

// The GPU's name as the app's graphics code gives it (Vulkan's deviceName, OpenGL's renderer), in
// the form `hw.gpu` takes: vendor first, words joined by `-`. Nothing when the vendor isn't known.
inline Maybe gpu_model(const std::string &name) {
  std::vector<std::string> w =
      detail::words(detail::before(detail::without_brackets(name), {"/PCIe", "/SSE2"}));
  auto has = [&](const char *word) {
    return std::any_of(w.begin(), w.end(),
                       [&](const std::string &x) { return detail::lower(x) == word; });
  };
  if (has("llvmpipe")) return "llvmpipe"; // no GPU: Mesa draws on the CPU
  if (has("nvidia") || has("geforce")) detail::vendor_first(w, "NVIDIA");
  else if (has("amd") || has("radeon")) detail::vendor_first(w, "AMD");
  else if (has("intel")) detail::vendor_first(w, "Intel");
  else return {};
  return detail::join(w);
}

// The named fields' values; ids it doesn't know are ignored.
inline Values collect(const std::vector<std::string> &fields, const System &system = System()) {
  using namespace detail;
  Values out;
  for (const std::string &id : fields) {
    Maybe text;
    std::optional<std::int64_t> number;
    if (id == "os.family") text = "linux";
    else if (id == "os.arch") text = arch();
    else if (id == "os.distro") {
      if (Maybe v = host_os(system, "ID")) text = token(*v);
    } else if (id == "os.version") {
      if (Maybe v = host_os(system, "VERSION_ID")) text = version(*v);
    } else if (id == "os.desktop") text = desktop(system);
    else if (id == "runtime.sandbox") text = sandbox(system);
    else if (id == "device.form_factor") text = form_factor(system);
    else if (id == "device.model") text = device_model(system);
    else if (id == "hw.cpu") text = cpu(system);
    else if (id == "hw.cpu_cores") number = cpu_cores(system);
    else if (id == "hw.ram") number = ram(system);
    else if (id == "hw.gpu") text = gpu_vendor(system);
    else if (id == "hw.gpu_driver") text = gpu_driver(system);
    else if (id == "locale.timezone") text = timezone(system);
    if (text) out.insert_or_assign(id, Value(*text));
    else if (number) out.insert_or_assign(id, Value(*number));
  }
  return out;
}

// The values as a JSON object. Every text is a token, so nothing in it needs escaping.
inline std::string to_json(const Values &values) {
  std::string out = "{";
  for (const auto &[id, value] : values) {
    if (out.size() > 1) out += ',';
    out += '"' + id + "\":";
    if (const auto *text = std::get_if<std::string>(&value)) out += '"' + *text + '"';
    else out += std::to_string(std::get<std::int64_t>(value));
  }
  return out + "}";
}

} // namespace icereport::platform

#endif // ICEREPORT_PLATFORM_HPP
