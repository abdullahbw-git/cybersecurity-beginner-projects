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

## Forward Windows Security events automatically

Install and run SentinelLog on the Windows computer that will act as the collector. Windows Event Forwarding sends events there, and SentinelLog imports sign-in successes (4624) and failures (4625) from the collector's **Forwarded Events** log. It keeps the original computer name and resumes from its saved bookmark after a restart.

### Set up a domain-joined collector and pilot computer

The following steps assume the collector and clients are joined to the same Active Directory domain. Start with an AD security group containing only the computer accounts you are authorized to monitor. For workgroup PCs, follow Microsoft's [non-domain HTTPS certificate setup](https://learn.microsoft.com/en-us/windows/win32/wec/setting-up-a-source-initiated-subscription#setting-up-a-non-domain-environment) before enabling the app.

1. On the collector, open an administrator terminal and run `winrm quickconfig` and `wecutil qc`. Keep the Windows Remote Management listener reachable only from the network that hosts your authorized sources.
2. Open **Event Viewer → Subscriptions → Create Subscription**. Name it `SentinelLog-Security`, set **Destination log** to **Forwarded Events**, and select **Source computer initiated**. Under **Select Computer Groups**, allow the AD computer group from above.
3. Under **Select Events**, use the **XML** tab, enable **Edit query manually**, and paste the query below. Under **Advanced**, choose **Minimize Latency** for the pilot. Enable **Read existing events** only if you want the initial backlog.
4. In the Group Policy applied to the source computers, open **Computer Configuration → Administrative Templates → Windows Components → Event Forwarding → Configure target Subscription Manager**. Enable it and add `Server=http://collector.example.internal:5985/wsman/SubscriptionManager/WEC,Refresh=60`, substituting the collector's internal FQDN. On the sources, make sure Windows Remote Management is running and grant **NETWORK SERVICE** membership in the local **Event Log Readers** group so it can read the Security channel. Apply the policy to the pilot computer.
5. Check the subscription's **Runtime Status** on the collector. Confirm a recent authorized sign-in appears under **Windows Logs → Forwarded Events**. If no matching events are generated on the source, check the source's **Audit Logon** policy.

```xml
<QueryList>
  <Query Id="0" Path="Security">
    <Select Path="Security">*[System[Provider[@Name='Microsoft-Windows-Security-Auditing'] and (EventID=4624 or EventID=4625)]]</Select>
  </Query>
</QueryList>
```

[Microsoft's source-initiated subscription guide](https://learn.microsoft.com/en-us/windows/win32/wec/setting-up-a-source-initiated-subscription)

### Connect SentinelLog

1. Run SentinelLog as a Windows account that can read **Forwarded Events**. You can check from that account with `wevtutil qe ForwardedEvents /c:1 /rd:true /f:xml`.
2. Set `WEF_ENABLED=true` in SentinelLog's local `.env` file and restart `app.py`.
3. Open **Authentication** to see the originating computer and collection source. **Data Sources** shows the last successful read and any errors. SentinelLog checks for new records every 30 seconds and drains larger backlogs in smaller batches.

Windows log retention limits how far back the app can read. Keep one SentinelLog process on the collector and avoid manually importing EVTX exports that overlap with already forwarded events.

## Other data sources

- **Devices** runs discovery on the active private Windows subnet. You can also add a device manually or import a router CSV with `ip,name,mac,device_type`.
- **Authentication** accepts a Windows Security `.evtx` export and reads successful and failed sign-ins.
- **Traffic Analytics** accepts a CSV with `ip,received_bytes,sent_bytes`. Optional columns are `mac,timestamp`.
- **Reports** exports local records as CSV or JSON.
