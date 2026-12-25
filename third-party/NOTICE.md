# Third-party notices and source inventory

No Proxy, No Party 1.0.1, Windows x64, public release.
The included `rust-dependencies.json` is generated from the locked Cargo metadata for x86_64-pc-windows-gnu. It contains exact versions, declared licenses, upstream repositories and available exact source commits. `licenses/` contains license texts from the installed registry crates; where five packages did not contain a standalone license file, the corresponding pinned upstream text (or the official MPL-2.0 text for selectors) and source URL are included. Upstream code is unmodified. Source distributions are also available from https://crates.io/ and the repositories listed in the inventory. This inventory does not certify third-party redistribution rights for every conceivable commercial use.

## Xray-core

XTLS Xray-core 26.12.22, MPL-2.0. Official Windows release https://github.com/XTLS/Xray-core/releases/tag/v26.12.22 ; source https://github.com/XTLS/Xray-core/tree/v26.12.22 .
Official release archive SHA-256 911102b2e68f91e38c44a54081657c25c586a1f4119a809b68e24c2e382a369d; packaged unmodified xray.exe SHA-256 ae822a90c80378365c4656b6606b3f226d36aa7cd4c1255c37fb8f031fcab3eb. Its LICENSE and README are in runtime/.

## WebView2 Loader

Microsoft Edge WebView2 Loader DLL 1.0.3800.47, x64, Authenticode Valid (Microsoft Corporation). The file from the locked webview2-com-sys crate was byte-identical to both x64 loader entries in the official Microsoft.Web.WebView2 NuGet package 1.0.3800.47.
NuGet source https://www.nuget.org/packages/Microsoft.Web.WebView2/1.0.3800.47 .
Official NuGet catalog package SHA-512 (base64): EASM6IwWa38ppWP825SH1xusVyN3fNCpi1xaDnHP80RVGgvCdBCwyw+Egqns3sdFSkWtDSp66Zj8NH6tFVmIiQ==.
Loader SHA-256 86545b66cdb0603bc26b626fb9ad610cb6e71f28d468f5ea66df23b03dda96d5.
The SDK package's exact LICENSE.txt and NOTICE.txt are included here. The Evergreen WebView2 Runtime is not bundled.
Official deployment docs: https://learn.microsoft.com/microsoft-edge/webview2/concepts/distribution .

## Optional explicit checks

IP.SB provides approximate exit country/ASN/ISP information for light personal use: https://ip.sb/api/ ; https://ip.sb/pricing/ ; https://ip.sb/privacy-policy/ .
Cloudflare's documented speedtest download endpoint is used for one bounded 1 MiB request only when the user explicitly selects speed test: https://github.com/cloudflare/speedtest/blob/main/README.md ; https://speed.cloudflare.com/ . These services see the proxy exit IP and ordinary request metadata; neither receives stored credentials. No telemetry or automatic geo/speed calls.

The development compiler/toolchain, Rust cache/source packages, fixtures, proxy profiles, credentials and other application data are not included in the portable distribution.
