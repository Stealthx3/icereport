icereport @VERSION@ for Linux, x86_64

A library apps bundle to let people report a problem. It censors a report before anything
leaves the app, and gives no sendable request without the person's consent.

  lib/libicereport.so.1                     the library; ship it under this name
  include/icereport.h                       the C functions, with what each takes and gives
  include/icereport.hpp                     C++17 binding
  include/icereport_platform.hpp            C++17 collector for system details
  share/icereport/kotlin/Icereport.kt       Kotlin binding, over JNA 5.12 or later
  share/icereport/kotlin/IcereportPlatform.kt  Kotlin collector for system details
  share/doc/icereport/report.c              a complete example in C
  share/doc/icereport/LICENSE-MIT           licence: this one or LICENSE-APACHE, your choice
  share/doc/icereport/third-party/          licences of what is compiled into the library: ship them too
  share/doc/icereport/SHA256SUMS            checksums of every other file here

It needs glibc @GLIBC@ or later. Guides, changelog and known limits:
https://github.com/Stealthx3/icereport/tree/v@VERSION@/docs
