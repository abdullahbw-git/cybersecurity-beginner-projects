# SentinelLog Home Monitor

SentinelLog is a local Windows dashboard for home device observations, DNS query history, Windows Security logs, alerts, and exports. It uses a local SQLite database.

## Start on Windows

Install Python 3.11 or newer, open PowerShell in this project folder, and run the following.

```powershell
py -3 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
Copy-Item .env.example .env
.\.venv\Scripts\python.exe app.py
```

If you already have a `.env` file, keep it and add any missing settings. Open [SentinelLog](http://127.0.0.1:5000/) on the same computer. The app creates `data/sentinellog.db` on first launch. Press Ctrl+C in PowerShell to stop the app.

## Connect AdGuard Home for live DNS

1. [Install AdGuard Home](https://adguard-dns.io/kb/adguard-home/getting-started/) if you do not already run it. In its settings, enable the query log.
2. Configure one test device to use AdGuard Home as its DNS server. Confirm that the device's lookups appear in AdGuard Home's Query Log. To cover more devices, use the router's DHCP DNS setting when the router supports it.
3. Open your local `.env` file and set `ADGUARD_URL` to the web interface address you use in the browser. Use loopback for same-computer HTTP or HTTPS for a separate resolver when available. Fill in the web interface username and password. Keep the credentials in your local `.env` file.

   ```dotenv
   ADGUARD_URL=http://127.0.0.1:3000
   ADGUARD_USER=your-web-interface-user
   ADGUARD_PASSWORD='your-web-interface-password'
   ```

4. Restart SentinelLog. Open **DNS Activity** and select **Synchronize DNS Records**. **Data Sources** shows the connection status and the most recent successful sync. The background worker checks once per minute.

From Windows, you can send a test DNS query with `nslookup example.com <AdGuard DNS server IP>`. If it appears in the AdGuard Home Query Log, sync again and check DNS Activity. The initial sync imports up to 500 recent entries. Later syncs catch up across pages within the resolver's retention window and the app's 20-page catch-up limit.

DNS monitoring depends on the clients using AdGuard Home. The dashboard runs on localhost and requires no public domain or DNS records.

## Other data sources

- **Devices** runs discovery on the active private Windows subnet. You can also add a device manually or import a router CSV with `ip,name,mac,device_type`.
- **Authentication** accepts a Windows Security `.evtx` export and reads successful and failed sign-ins.
- **Traffic Analytics** accepts a CSV with `ip,received_bytes,sent_bytes`. Optional columns are `mac,timestamp`.
- **Reports** exports local records as CSV or JSON.
