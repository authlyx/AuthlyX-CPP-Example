# AuthlyX C++ SDK

Official C++ SDK and console example for AuthlyX V3 (3.1).

Full documentation: https://docs.authlyx.dev

## Requirements

- Windows 7 SP1 or newer with current updates, 64-bit or 32-bit
- Any C++11 compiler: Visual Studio 2015 or newer (any platform toolset from v140 on), clang-cl or MinGW-w64
- Windows SDK 8.1 or 10

That is all. `AuthlyX.h` is the whole SDK. It uses the HTTPS, hashing and protected-storage functions built into Windows (WinHTTP, CNG and DPAPI) and links them by itself, so there is nothing to install and your exe needs no extra DLLs. JSON support (nlohmann/json 3.12.0, MIT) is included in the file. If your project already has nlohmann/json on its include path, the SDK uses your copy instead.

## Run the example

1. Clone or download this repository.
2. Open `AuthlyX-CPP-Example/main.cpp` and put your app key and version where the app is created:

```cpp
AuthlyX app("YOUR_APP_KEY", "1.0.0");
```

3. Open `AuthlyX-CPP-Example.sln` in Visual Studio and press **F5**.

You can find the app key under your app's credentials in the [dashboard](https://dash.authlyx.dev). CMake works too:

```bat
cmake -S . -B build
cmake --build build --config Release
```

## Add it to your own project

Copy `AuthlyX.h` next to your source files and include it:

```cpp
#include "AuthlyX.h"
#include <iostream>

int main()
{
    AuthlyX app("YOUR_APP_KEY", "1.0.0");

    auto connected = app.initialize().get();
    if (!connected.ok())
    {
        std::cout << connected.message << '\n';
        return 1;
    }

    auto signedIn = app.login("YOUR_LICENSE_KEY").get();
    std::cout << signedIn.message << '\n';
}
```

The header works with any C++ Language Standard setting, any platform toolset from Visual Studio 2015 (v140) onward and Windows SDK 8.1 or 10, so you can drop it into an existing project without changing its settings. With MinGW, add `-std=c++11` or newer, and add `-lwinhttp -lbcrypt -lcrypt32 -ladvapi32 -luser32 -lshell32` when linking.

On Linux and macOS the same header uses OpenSSL 3 and libcurl instead, and you pass your own system ID and protected store through `authlyx::options`.

Every call returns a `std::future`. Calling `.get()` waits for the reply, so in a GUI app do that on a worker thread and not on the UI thread. Most methods also take a callback if you prefer that style.

## Signing in

```cpp
app.login("YOUR_USERNAME", "YOUR_PASSWORD").get();
app.login("YOUR_LICENSE_KEY").get();
app.deviceLogin().get();
```

Device login signs in the current Windows user without a form. The device has to be approved in your app first. See [Device login](https://docs.authlyx.dev/guides/device-login).

After signing in, `app.userData()` gives you the account details with the same names as the C# SDK:

```cpp
auto user = app.userData();
std::string username = user.Username;
std::string plan = user.Plan;
std::string expiry = user.ExpiryDate;
std::string daysLeft = user.IsLifetime ? "Lifetime" : std::to_string(user.DaysLeft) + "D";

bool aim = user.HasFeature("aim");
std::string quality = user.Feature("quality");
int fov = user.FeatureInt("fov", 90);
bool vip = user.MetaBool("vip");
```

Missing or wrong-type values return `""`, `0`, `false` or the fallback you pass, never an error. Each call returns a fresh copy, so it is safe from any thread and cheap enough to call every frame. Dates look like `2027/04/30`, and `ExpiryDate` is `Lifetime` for lifetime access.

## Methods

| Area | Methods |
| --- | --- |
| Connect | `initialize` |
| Sign in | `login`, `licenseLogin`, `deviceLogin`, `registerUser`, `logout` |
| Account | `userData`, `changePassword`, `redeemLicense`, `checkSession` |
| Features | `getFeatures`, `getFeature`, `checkFeature` |
| Metadata | `getAllMetadata`, `getMetadata`, `checkMetadata`, `setMetadata` |
| Cloud variables | `getVariable`, `updateVariable` |
| Scripts | `getScript` |
| Logs and webhooks | `log`, `sendWebhook` |
| Offline access | `saveOfflineAccess`, `hasOfflineAccess`, `hasAccess` |

Each method has its own page with examples under [SDK methods](https://docs.authlyx.dev/sdks/methods/login).

## Starting up and updates

`initialize()` returns one of these codes:

| Code | Success | Meaning |
| --- | --- | --- |
| `APP_INITIALIZED` | Yes | Connected. Continue to sign-in. |
| `OFFLINE_MODE` | Yes | No internet, but this PC has saved offline access. |
| `NETWORK_...` | No | No internet and nothing saved. Offer to try again. |
| `UPDATE_REQUIRED` | No | This version is older than the one set in your dashboard. |
| `VERSION_MISMATCH` | No | This version is newer than the dashboard version and is not allowed. |

On Windows the SDK shows update messages for you: an **Update required** or **Version not supported** box when this version is refused, and an **Update available** box once after sign-in when a newer release exists. Each one shows the release notes and offers to open the download page. Set versions and download links under your app's **Updates** settings in the [dashboard](https://dash.authlyx.dev).

To show your own screen instead, turn the box off:

```cpp
auto options = authlyx::defaultOptions("YOUR_APP_KEY", "1.0.0");
options.update_prompt = false;
AuthlyX app(options);
```

The failed result's `update` data then has `version`, `notes` and `url`. More in [Updates](https://docs.authlyx.dev/guides/updates) and [Allowed Versions](https://docs.authlyx.dev/guides/allowed-versions).

## Offline access

Once someone is signed in, `saveOfflineAccess()` stores a signed permit on that PC. If they open your app later without internet, `initialize()` succeeds with the code `OFFLINE_MODE`, and they sign in with the same username and password or license key, and the SDK checks it against the saved permit. Each permit belongs to one app and one account, and signing out removes it. More in [Offline access](https://docs.authlyx.dev/guides/offline).

## Errors

A failed call gives you a `code` and a `message` you can show to the user. `initialize()` returns a result even without internet. Other calls throw `authlyx::error` for network problems and setup errors, so wrap them in `try`. All codes are listed in [Errors](https://docs.authlyx.dev/api-reference/errors).

## Coming from 3.0

Replace `AuthlyX.h` with this one and remove OpenSSL, libcurl, nlohmann/json and vcpkg from your project, plus any `libcurl.dll`, `libcrypto-3-x64.dll`, `libssl-3-x64.dll` or `zlib1.dll` next to your exe. Your code does not change. Cancellation tokens are `authlyx::stop_source` / `authlyx::stop_token`, which are the standard `std::` types on C++20.

## Coming from 2.4

V3 is a new SDK, not a drop-in update. Apps use an app key instead of the old owner ID and secret, and the method names changed. Read [Move from V2 to V3](https://docs.authlyx.dev/api-reference/migration) before you switch.

## License

MIT. See `LICENSE.txt`.
