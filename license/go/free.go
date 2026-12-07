package license

// FreeKey is the public Free edition key: tier "free", 1 server, no modules,
// no expiry, signed with the vendor key like any other license. A console
// with no key of its own runs under it (panel: config fleet.free_license_key,
// the same string; crosscheck.sh checks they match). It is only a fallback:
// any key the panel stored beats it, whatever its issue date.
const FreeKey = "eyJsaWQiOiJGUkVFIiwiY3VzdG9tZXIiOiJTZXJ2ZXJLZWVsIEZyZWUiLCJ0aWVyIjoiZnJlZSIsIm1heF9zZXJ2ZXJzIjoxLCJtb2R1bGVzIjpbXSwiaXNzdWVkIjoiMjAyNi0xMi0wNSIsImV4cGlyZXMiOm51bGwsInVwZGF0ZXNfdW50aWwiOm51bGx9.DEo58uhbWBAGeFYMK8zpQ4kw6DxP8KUmy1GsFxa3qDmF-slsQ5pSopT8ve_as2xXt_GkOQB6mo1mQaA9lg9eAw"
