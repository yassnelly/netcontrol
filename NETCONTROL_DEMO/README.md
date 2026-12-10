# NETCONTROL – Network Infrastructure Demonstration

NETCONTROL is a local Windows 11 demonstration dashboard built with Flask and SQLite. It is intended to run on the laptop that hosts Windows Mobile Hotspot. It is not published to the internet.

## Included working modules

- **Dashboard:** current network adapter status, hotspot adapter status, live upload/download readings, connected-client count, and current alerts.
- **Hotspot Control:** opens the Windows Mobile Hotspot settings page. Windows remains responsible for enabling/configuring the hotspot.
- **Network Monitor:** samples byte counters from the active Microsoft Wi-Fi Direct virtual adapter and calculates traffic rates. The adapter is detected dynamically instead of relying on a fixed Windows adapter name.
- **Device Management:** reads connected tethering clients through the Windows tethering API, correlates their MAC addresses with the Windows neighbor table, and records first/last-seen sessions. Device labels can be saved locally.
- **Alerts History:** records newly detected devices and threshold-based traffic alerts.
- **Analytics:** stores traffic samples in SQLite and summarizes daily, weekly, and peak usage.
- **Content Moderation & DNS Activity:** connects to the user's existing NextDNS profile, retrieves recent DNS query logs, shows blocked/allowed/default decisions, block reasons, client/device labels supplied by NextDNS, top domains, and summary counts. Logs refresh every 30 seconds while the page is open.
- **Settings:** adjusts polling interval, traffic alert thresholds, and history retention.

## Deliberately removed

These controls were removed because the previous implementation only saved policy values and did not enforce them on Windows Mobile Hotspot traffic:

- Per-device block/allow policies
- Bandwidth profiles and per-device speed limits
- Manual website activity records
- Domain/category rules presented as content moderation

NETCONTROL reads DNS activity and moderation decisions from the configured NextDNS profile. Filtering categories and policies are managed in the NextDNS dashboard. DNS logs do not reveal the contents of HTTPS pages.

## Requirements

- Windows 11 (Pro recommended)
- Python 3.10+
- Administrator permission (needed to read Windows network/tethering information)
- Windows Mobile Hotspot enabled for client detection and hotspot-interface traffic monitoring

## Start

1. Extract this ZIP to a writable folder, such as `C:\NETCONTROL`.
2. Make sure Python 3.10+ and the Windows Python launcher (`py`) are installed.
3. Double-click `START_NETCONTROL.bat`.
4. Approve the Windows administrator prompt.
5. The launcher creates a virtual environment, installs the required Python packages, and starts the local server.
6. Open `http://127.0.0.1:5000`.

The app runs locally on the laptop. It does not need to be published or hosted online.

## Demonstration notes

- Start Windows Mobile Hotspot and connect at least one test device before demonstrating connected-client detection.
- Generate ordinary internet traffic from a connected client to see traffic counters change.
- Traffic rates are measured at the hotspot virtual adapter. They represent aggregate hotspot-interface traffic, not per-device bandwidth.
- Client names and IP addresses depend on what Windows exposes; MAC address is the most reliable device key, subject to client MAC randomization.
- Device history is based on periodic detection snapshots, not packet-level session inspection.
- The included SQLite database is preserved. Back it up before testing if it contains records you want to keep.

## Validation status

The package's Python source compiles and the inline JavaScript passes Node syntax checking. Runtime behavior still depends on the Windows 11 host, Windows Mobile Hotspot state, adapter naming, and administrator permissions. The application has not been executed against your laptop from this build environment.


## NextDNS laptop configuration

NextDNS is configured once on this demo laptop, not through the web page. Open `nextdns.local.json` in the NETCONTROL folder and set the API key in the `api_key` field. The profile ID is already set to `aa3671`. Save the file and restart NETCONTROL. The DNS page then reads this local configuration and only provides connection status, a connection test, and DNS activity.

This is a private, single-laptop demo configuration. The API key is stored as plain text in `nextdns.local.json`, so keep that file on the demo laptop and do not distribute it with a real key inside. The ZIP contains only a placeholder.

The API integration uses `GET https://api.nextdns.io/profiles/{profile}/logs` with the `X-Api-Key` header. Logs are fetched with a bounded request and a 24-hour time window, then refreshed every 30 seconds while the page is open.

### Device identity limitation

The device name shown in the DNS log is the identity returned by NextDNS. In a Windows Mobile Hotspot/ICS topology, this may be the Windows host name rather than the downstream client's name. NETCONTROL does not guess a MAC address from a shared gateway log. Per-client attribution is a separate local correlation capability and is not claimed as complete in this build.
