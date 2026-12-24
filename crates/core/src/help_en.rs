//! English text for the public Help and error catalog. Never render raw provider errors.
use crate::help::HelpArticle;

fn article(code: &'static str, title: &'static str, when: &'static str,
           steps: &[&'static str], warning: Option<&'static str>) -> HelpArticle {
    HelpArticle { code, title, when, steps: steps.to_vec(), warning }
}

pub fn articles() -> Vec<HelpArticle> {
    vec![
        article("legacy_proxygateway", "Existing ProxyGateway setup",
            "The manager found an existing local gateway or protection rules. It will not weaken them.",
            &["Save a profile in the new manager and select Check compatibility. This check does not turn anything off.",
              "Save your work in ChatGPT and Antigravity, then select Switch to the new manager. After checking the proxy, the manager will ask these apps to close. If any processes remain, Windows will ask separately before forcing them to close. You may lose unsaved work.",
              "Approve the Windows prompt using your own account. The new rules block direct access for these apps even when the proxy is disconnected. Once verification finishes, select Connect and launch the apps from the manager.",
              "Your old gateway, scheduled task, shortcuts and rules stay in place. If port 18819 is in use, migration stops. Passwords from the old gateway are not imported."],
            Some("The old rules may cover additional processes. Do not turn off the firewall or delete the old rules to run this check.")),
        article("profile_input", "Proxy settings", "The address, port, protocol or sign-in details did not pass validation.",
            &["Choose HTTP or SOCKS5, enter a hostname or IP address, and use a port from 1 to 65535. You can paste a complete proxy URI into the server field.",
              "Enter a username and password if your provider requires them. The manager supports an empty password, but a particular SOCKS5 server may require one.",
              "Save the profile and open Diagnostics. Do not paste credentials into chats or reports."], None),
        article("profile_password", "Enter the password again", "The address, protocol, port or username changed for this profile.",
            &["Select the correct profile and enter its password again. The manager will not reuse a saved password for a different server.",
              "If your provider only requires a username, explicitly clear the password and leave it blank."],
            Some("Credentials are not copied between servers.")),
        article("profile_off", "Disconnect the proxy first", "This action requires the proxy to be disconnected.",
            &["Select Disconnect. Open app windows stay open and the protection rules stay in place.",
              "Switch profiles, compare proxies, or import or export profiles, then reconnect manually."], None),
        article("profile_limit", "Manage profiles", "The profile is missing, its name is ambiguous or the limit has been reached.",
            &["Choose an existing profile or use a unique name between 1 and 48 characters long.",
              "Keep at least one profile. You can have up to 40 profiles, including imported ones."], None),
        article("profile_storage", "Settings are unavailable or damaged", "Local settings protected by Windows DPAPI could not be read or saved.",
            &["Run the manager under the same Windows account. DPAPI does not transfer your password to another PC.",
              "Close the manager and back up its data folder before attempting recovery. Do not delete encrypted files without identifying them.",
              "If the data folder is damaged or is a link, get help with recovery. The manager deliberately leaves it untouched."],
            Some("Do not share encrypted settings, configuration files from other programs or credentials.")),
        article("proxy_port", "Local port in use", "The gateway port is already in use or the manager could not confirm that its own Xray process owns it.",
            &["Do not terminate an unknown process. If you knowingly opened another instance of this manager, use its Exit command.",
              "Leave other v2rayN, Xray and ProxyGateway processes alone. Check protection status and retry when the required port is free."],
            Some("The manager does not take a port away from another process or stop that process.")),
        article("engine_missing", "Xray not found", "The verified runtime is missing from the manager's folder.",
            &["Extract the entire portable ZIP or reinstall from a verified installer of the same version. The EXE and the runtime folder must be in the same directory.",
              "Do not replace the bundled gateway with an unverified binary."], None),
        article("engine_integrity", "Xray checksum mismatch", "The manager will not run an unverified Xray binary.",
            &["Do not run the changed binary. Check the release's SHA-256 checksum and extract the verified manager package again.",
              "Leave your antivirus on and heed Windows security warnings."],
            Some("The integrity check must pass before Xray can run.")),
        article("gateway_process", "Local gateway unavailable", "The gateway exited, its process could not be isolated or its ownership could not be verified.",
            &["Check the saved profile and proxy availability, then open Diagnostics. If the gateway has exited, any open app windows stay open.",
              "If the problem persists, reinstall the complete verified package and report the error code. Do not stop services belonging to other apps."], None),
        article("proxy_unreachable", "Proxy did not respond or rejected the tunnel", "A connection through the selected proxy could not be verified.",
            &["Check the address, port, HTTP or SOCKS5 setting, username and password against your provider's details. Check that the proxy has not expired.",
              "Save the profile and open Diagnostics. Response time includes the proxy and the remote service; it is an estimate. To compare other profiles, disconnect first.",
              "Do not use a direct connection or turn off protection for this check."], None),
        article("tls", "HTTPS/TLS check failed", "The tunnel could not establish a verified TLS connection to the service.",
            &["Check the Windows clock, the proxy settings and whether the destination service is available. You can try another verified profile.",
              "If the service cannot be reached through this proxy, the app will not launch. Keep TLS verification on and do not install untrusted certificates."], None),
        article("geo_unavailable", "External IP address unavailable", "IP.SB did not return data through the active proxy.",
            &["Confirm that the proxy is connected, then check the IP again later. The external service may be temporarily unavailable.",
              "If other HTTPS checks work, missing IP, country or ASN information does not by itself mean the gateway is down. The manager does not guess the data center."], None),
        article("speed_unavailable", "Speed test unavailable", "The limited HTTPS test did not finish, or the test service was unavailable.",
            &["Connect the proxy first. Run the test again when the service is available.",
              "1 MiB is the amount downloaded, not the speed. The result in Mbps is approximate. The test does not use a direct connection."], None),
        article("firewall_unverified", "Windows protection not verified", "The manager could not verify the current apps' rules or the active Windows Firewall profiles.",
            &["Select Verify in the Protection row. This only reads the rules. If an app has been updated, close its processes normally before setting up protection again.",
              "If no conflicting legacy protection is present, choose Set up protection and review the Windows elevation prompt before approving it under the same account.",
              "If Windows policy does not allow local rules, contact your administrator. The manager does not change global policy."],
            Some("Checking rule configuration is not a live network test. Do not turn off the firewall.")),
        article("firewall_changed", "Protection not verified", "Verify the current rules manually. The manager may have stopped its own gateway.",
            &["You can leave the apps open or close them yourself. Check the protection rules, the current app versions and the Windows profile.",
              "Do not launch protected apps through the manager until protection is verified. To set up protection again, close the apps and approve the Windows prompt."], None),
        article("app_running", "App already running", "The manager cannot guarantee which proxy settings an existing instance is using.",
            &["Close the app and its background processes normally. Do not terminate unrelated processes.",
              "Launch the app again using the manager or its shortcut. If you rely on the app for communication, arrange another way to stay in touch before closing it."], None),
        article("custom_app_changed", "App file changed", "The EXE no longer matches the registered file or is unavailable.",
            &["If you updated the app yourself, disconnect the proxy and confirm the updated EXE in app settings.",
              "In protected mode, run a manual check before launching. The old verification does not transfer automatically."], None),
        article("custom_app_missing", "App not found", "The registered app ID is missing or has been removed.",
            &["Open app settings and check whether the app is still registered.",
              "If you removed it, register the EXE again and create a new shortcut. The old shortcut will not open a different app."], None),
        article("custom_app_registry", "Check the app list", "An app entry is invalid or duplicated, or the local app list is damaged.",
            &["Select a regular local EXE, not a link, and add it only once.",
              "Do not overwrite a damaged app list or replace its protection rules without first identifying them."], None),
        article("app_missing", "App not found or not trusted", "The manager did not find a supported official installation.",
            &["Install the official version of ChatGPT Desktop, Antigravity App or Google Chrome, as applicable. Do not use an unverified copy of the EXE.",
              "After updating or reinstalling, check the detected versions and rules. Chrome Proxy does not provide a system-wide kill switch."], None),
        article("uac", "Windows setup not confirmed", "Elevation was canceled or unavailable, or a different Windows account was used.",
            &["If you intend to set up protection, start setup from the manager, read the warning and approve the elevation prompt using your own Windows account.",
              "Do not routinely run the manager as administrator or weaken Windows Firewall."], None),
        article("shortcut_conflict", "Shortcut already exists", "The shortcut name is in use by a different target, set of arguments or link.",
            &["The manager does not replace original app shortcuts or unrelated shortcuts. Select a new .lnk file or a shortcut that the manager created earlier.",
              "If it is your own outdated manager shortcut after moving the manager, rename or remove that shortcut yourself, then create a new one. Leave the app's original shortcuts alone."], None),
        article("shortcut_icon", "Original icon unavailable", "The manager created the shortcut using its own icon.",
            &["Confirm that the official app is installed.",
              "Create the shortcut again. If the manager verifies that it owns the existing shortcut, it updates only the icon and keeps the target and arguments."], None),
        article("autostart_conflict", "Unverified startup entry", "Another path or set of arguments is using the startup entry name.",
            &["In Windows Startup apps, check only the entry for this manager. Do not remove unrelated entries.",
              "Check that the manager is in the intended installation folder, then enable automatic startup again. Startup opens only the manager, not Xray."], None),
        article("startup", "Startup setting not saved", "The manager could not verify its own Windows startup entry.",
            &["Make sure the manager is in a regular local folder with a short path. Select window or tray mode and explicitly enable startup again.",
              "Windows policy may restrict startup. The manager does not edit entries belonging to other apps or modify StartupApproved."], None),
        article("import_export", "Profile import or export failed", "The file or profile format is not supported.",
            &["Export to a new regular JSON file. For import, use a version 1 file of at most 64 KiB with no usernames, passwords or unknown fields.",
              "After import you can have up to 40 profiles. Existing profiles are not replaced. Enter sign-in details separately after importing."], None),
        article("comparison", "Comparison did not finish", "There are no eligible profiles, there are too many, or the test was canceled.",
            &["Disconnect the proxy, save between 1 and 8 configured profiles, then start the comparison.",
              "Canceling keeps only the results already received. The manager does not switch profiles automatically or download in the background."], None),
        article("settings", "Interface setting not saved", "The close action, startup mode or local preferences could not be saved or applied.",
            &["Try selecting the setting again. If the settings file is unavailable, the manager does not apply the new mode without confirmation that it was saved.",
              "In Ask mode, you can minimize or exit just this once. Select Remember my choice only if you want to change the default. Choosing Exit in the tray shuts down only this manager's gateway."], None),
        article("busy", "Operation in progress", "The manager is running a check, connecting or taking a measurement.",
            &["Wait for the result. You can cancel a speed test or profile comparison. Exiting the manager disconnects only its own gateway.",
              "Do not start a second protection change at the same time."], None),
        article("cancelled", "Operation canceled", "You stopped the check or measurement.",
            &["This does not necessarily mean there is a problem. If you still need the result, run the check again."], None),
        article("windows", "Windows operation failed", "A local check did not produce a verified result, or the required system path or account was unavailable.",
            &["Check that you have 64-bit Windows 10 or 11 and WebView2, and run the manager under your regular account. Try the check again later.",
              "If the error persists, include the error category code when you contact support. Do not send sensitive data or change global policies by hand."], None),
        article("general", "Troubleshooting", "The manager could not finish the action.",
            &["Check the profile, gateway and protection status. Open Diagnostics or select Verify in the Protection row.",
              "If the manager found legacy protection, leave it in place and select Check compatibility. Do not enable a direct connection or turn off the firewall."], None),
    ]
}

// Only these public messages may cross the presentation boundary. Unknown input is never echoed.
pub fn public_error_for(code: &str) -> &'static str {
    match code {
        "legacy_proxygateway" => "Check compatibility with ProxyGateway before switching.",
        "profile_input" => "Check the proxy settings and sign-in details.",
        "profile_password" => "The profile settings changed. Enter the password again.",
        "profile_off" => "Disconnect the proxy first.",
        "profile_limit" => "Check the profile name, its availability and the profile limit.",
        "profile_storage" => "Could not read or save local settings.",
        "proxy_port" => "The local port is unavailable. No other processes were changed.",
        "engine_missing" => "The bundled Xray engine was not found. Check that the package is complete.",
        "engine_integrity" => "Xray failed the integrity check and will not be started.",
        "gateway_process" => "The local gateway is unavailable or could not be verified.",
        "proxy_unreachable" => "The proxy did not respond or could not establish the tunnel. Check the proxy settings.",
        "proxy_recovering" => "Reconnecting to the proxy. App launches are paused.",
        "proxy_retry_exhausted" => "The proxy did not respond after several attempts. Connect again.",
        "tls" => "The secure TLS connection could not be verified.",
        "geo_unavailable" => "Could not get external IP information through the proxy.",
        "speed_unavailable" => "Could not measure the connection speed through the proxy.",
        "firewall_unverified" => "Windows protection has not been verified.",
        "firewall_changed" => "Protection is no longer verified. Run a manual check.",
        "app_running" => "This app is already running. Close it and its background processes normally before launching it here.",
        "custom_app_changed" => "The app file changed or is unavailable. Check the registered EXE.",
        "custom_app_missing" => "This app is not in the list. Check app settings.",
        "custom_app_registry" => "Check the selected EXE and the app list.",
        "app_missing" => "No trusted installation of this app was found.",
        "uac" => "Windows setup was not confirmed. Check permission to elevate.",
        "shortcut_conflict" => "The managed shortcut conflicts with an existing file. Nothing was replaced.",
        "shortcut_icon" => "The original icon is unavailable.",
        "autostart_conflict" => "An unverified startup entry was found. It was not changed.",
        "startup" => "Automatic startup could not be verified.",
        "import_export" => "Could not import or export profiles.",
        "comparison" => "Could not finish comparing profiles.",
        "settings" => "Could not save or apply the interface setting.",
        "busy" => "Wait for the current operation to finish.",
        "cancelled" => "Operation canceled.",
        "windows" => "Could not complete the local Windows operation.",
        _ => "Could not complete the action. Try the check again or open Help.",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;

    #[test]
    fn translations_match_every_russian_article() {
        let ru = crate::help::articles();
        let en = articles();
        assert_eq!(en.len(), ru.len());
        let keys: BTreeSet<_> = en.iter().map(|a| a.code).collect();
        assert_eq!(keys.len(), en.len());
        assert_eq!(keys, ru.iter().map(|a| a.code).collect::<BTreeSet<_>>());
        for a in &en {
            let r = ru.iter().find(|r| r.code == a.code).unwrap();
            assert!(a.title != r.title && !a.title.trim().is_empty() && !a.when.trim().is_empty());
            assert_eq!(a.steps.len(), r.steps.len(), "steps for {}", a.code);
            assert_eq!(a.warning.is_some(), r.warning.is_some(), "warning for {}", a.code);
            for s in [&a.title, &a.when].into_iter().copied().chain(a.steps.iter().copied()).chain(a.warning) {
                assert!(!s.trim().is_empty() && s.is_ascii(), "untranslated or empty: {}", a.code);
            }
            if a.code != "general" { assert_ne!(public_error_for(a.code), public_error_for("general")); }
        }
        for code in ["proxy_recovering", "proxy_retry_exhausted"] { assert_ne!(public_error_for(code), public_error_for("general")); }
        assert_eq!(public_error_for("private OS details must not be echoed"), public_error_for("general"));
    }
}
