// verificator.exe — agent d'attestation SEB (poste étudiant, sans dépendance).
//   sans argument            -> mode INSTALL : se copie dans %LOCALAPPDATA% et
//                               enregistre le protocole sebverify:// (HKCU, no admin)
//   "sebverify://check?..."  -> mode HANDLER : hash SEB + détecte VM/RDP, POST le
//                               verdict sur attest_nonce.php (auth par nonce)
// Compile : csc /target:exe /out:verificator.exe /r:System.dll verificator.cs
using System;
using System.IO;
using System.Net;
using System.Text;
using System.Collections.Generic;
using System.Security.Cryptography;
using System.Runtime.InteropServices;
using Microsoft.Win32;

class Verificator
{
    const string SebDir = @"C:\Program Files\SafeExamBrowser\Application";
    static readonly string[] Files = {
        "SafeExamBrowser.Client.exe","SafeExamBrowser.exe","SafeExamBrowser.Monitoring.dll",
        "SafeExamBrowser.Configuration.dll","SafeExamBrowser.UserInterface.Desktop.dll",
        "SafeExamBrowser.WindowsApi.dll"
    };

    [DllImport("user32.dll")] static extern int GetSystemMetrics(int n);

    // --- Authenticode (WinVerifyTrust) : validité de la signature ---
    [StructLayout(LayoutKind.Sequential)]
    struct WINTRUST_FILE_INFO {
        public uint cbStruct;
        [MarshalAs(UnmanagedType.LPWStr)] public string pcwszFilePath;
        public IntPtr hFile; public IntPtr pgKnownSubject;
    }
    [StructLayout(LayoutKind.Sequential)]
    struct WINTRUST_DATA {
        public uint cbStruct; public IntPtr pPolicyCallbackData; public IntPtr pSIPClientData;
        public uint dwUIChoice; public uint fdwRevocationChecks; public uint dwUnionChoice;
        public IntPtr pFile; public uint dwStateAction; public IntPtr hWVTStateData;
        public IntPtr pwszURLReference; public uint dwProvFlags; public uint dwUIContext;
        public IntPtr pSignatureSettings;
    }
    [DllImport("wintrust.dll", ExactSpelling = true, CharSet = CharSet.Unicode)]
    static extern uint WinVerifyTrust(IntPtr hwnd, [MarshalAs(UnmanagedType.LPStruct)] Guid action, IntPtr pWVTData);
    static readonly Guid GENERIC_VERIFY_V2 = new Guid("00AAC56B-CD44-11d0-8CC2-00C04FC295EE");

    static bool SigValid(string path) {
        var fi = new WINTRUST_FILE_INFO();
        fi.cbStruct = (uint)Marshal.SizeOf(typeof(WINTRUST_FILE_INFO));
        fi.pcwszFilePath = path;
        IntPtr pFile = Marshal.AllocHGlobal(Marshal.SizeOf(typeof(WINTRUST_FILE_INFO)));
        Marshal.StructureToPtr(fi, pFile, false);
        var wd = new WINTRUST_DATA();
        wd.cbStruct = (uint)Marshal.SizeOf(typeof(WINTRUST_DATA));
        wd.dwUIChoice = 2;             // WTD_UI_NONE
        wd.fdwRevocationChecks = 0;    // WTD_REVOKE_NONE
        wd.dwUnionChoice = 1;          // WTD_CHOICE_FILE
        wd.pFile = pFile;
        wd.dwStateAction = 1;          // WTD_STATEACTION_VERIFY
        IntPtr pData = Marshal.AllocHGlobal(Marshal.SizeOf(typeof(WINTRUST_DATA)));
        Marshal.StructureToPtr(wd, pData, false);
        uint res = WinVerifyTrust(IntPtr.Zero, GENERIC_VERIFY_V2, pData);
        wd.dwStateAction = 2;          // WTD_STATEACTION_CLOSE
        Marshal.StructureToPtr(wd, pData, false);
        WinVerifyTrust(IntPtr.Zero, GENERIC_VERIFY_V2, pData);
        Marshal.FreeHGlobal(pData); Marshal.FreeHGlobal(pFile);
        return res == 0;
    }

    static string Signer(string path) {
        try { return System.Security.Cryptography.X509Certificates.X509Certificate.CreateFromSignedFile(path).Subject; }
        catch { return ""; }
    }

    static int Main(string[] args)
    {
        try {
            if (args.Length > 0 && args[0].StartsWith("sebverify://", StringComparison.OrdinalIgnoreCase))
                return Handler(args[0]);
            return Install();
        } catch (Exception e) {
            Console.WriteLine("ERROR: " + e.Message);
            return 1;
        }
    }

    static int Install()
    {
        string dest = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "SebVerificator");
        Directory.CreateDirectory(dest);
        string exe = Path.Combine(dest, "verificator.exe");
        string self = System.Reflection.Assembly.GetExecutingAssembly().Location;
        if (!string.Equals(self, exe, StringComparison.OrdinalIgnoreCase)) File.Copy(self, exe, true);

        using (RegistryKey k = Registry.CurrentUser.CreateSubKey(@"Software\Classes\sebverify")) {
            k.SetValue("", "URL:SEB Verify Protocol");
            k.SetValue("URL Protocol", "");
            using (RegistryKey c = k.CreateSubKey(@"shell\open\command"))
                c.SetValue("", "\"" + exe + "\" \"%1\"");
        }
        Console.WriteLine("Verificator installe. sebverify:// -> " + exe);
        Console.WriteLine("Tu peux fermer cette fenetre.");
        return 0;
    }

    static int Handler(string url)
    {
        ServicePointManager.SecurityProtocol = (SecurityProtocolType)3072; // TLS 1.2
        var q = ParseQuery(url);
        string nonce, baseUrl;
        if (!q.TryGetValue("nonce", out nonce) || !q.TryGetValue("base", out baseUrl)) return 2;

        var sb = new StringBuilder();
        sb.Append("{\"sebversion\":\"").Append(Esc(SebVersion())).Append("\",");
        sb.Append("\"machineid\":\"").Append(Esc(MachineId())).Append("\",\"hashes\":{");
        bool first = true;
        foreach (var f in Files) {
            string p = Path.Combine(SebDir, f);
            if (!File.Exists(p)) continue;
            if (!first) sb.Append(",");
            sb.Append("\"").Append(f).Append("\":\"").Append(HashFile(p)).Append("\"");
            first = false;
        }
        sb.Append("},");
        List<string> vm = DetectVM();
        sb.Append("\"env\":{\"vm\":").Append(vm.Count > 0 ? "true" : "false");
        sb.Append(",\"vm_reason\":\"").Append(Esc(string.Join(",", vm.ToArray()))).Append("\"");
        sb.Append(",\"remote\":").Append((GetSystemMetrics(0x1000) != 0) ? "true" : "false").Append("}");

        // Signatures Authenticode par fichier (contrôle principal, version-proof).
        sb.Append(",\"sigs\":{");
        first = true;
        foreach (var f in Files) {
            string p = Path.Combine(SebDir, f);
            if (!File.Exists(p)) continue;
            if (!first) sb.Append(",");
            sb.Append("\"").Append(f).Append("\":{\"v\":").Append(SigValid(p) ? "true" : "false");
            sb.Append(",\"s\":\"").Append(Esc(Signer(p))).Append("\"}");
            first = false;
        }
        sb.Append("}}");

        byte[] data = Encoding.UTF8.GetBytes(sb.ToString());
        var req = (HttpWebRequest)WebRequest.Create(baseUrl.TrimEnd('/') + "/local/sebfix/attest_nonce.php?nonce=" + Uri.EscapeDataString(nonce));
        req.Method = "POST"; req.ContentType = "application/json"; req.ContentLength = data.Length;
        using (var s = req.GetRequestStream()) s.Write(data, 0, data.Length);
        using (var resp = (HttpWebResponse)req.GetResponse())
        using (var rd = new StreamReader(resp.GetResponseStream()))
            Console.WriteLine(rd.ReadToEnd());
        return 0;
    }

    static string HashFile(string p)
    {
        using (var sha = SHA256.Create())
        using (var fs = File.OpenRead(p)) {
            var sb = new StringBuilder();
            foreach (var b in sha.ComputeHash(fs)) sb.Append(b.ToString("x2"));
            return sb.ToString();
        }
    }

    static string SebVersion()
    {
        string p = Path.Combine(SebDir, "SafeExamBrowser.exe");
        if (File.Exists(p)) {
            var fv = System.Diagnostics.FileVersionInfo.GetVersionInfo(p).FileVersion;
            if (!string.IsNullOrEmpty(fv)) return fv.Trim();
        }
        return "unknown";
    }

    static string MachineId()
    {
        try { using (var k = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\Cryptography"))
            if (k != null) return ("" + k.GetValue("MachineGuid")); } catch {}
        return "unknown";
    }

    static List<string> DetectVM()
    {
        // "Suis-je DANS une VM ?" via l'identité hardware (BIOS) + outils invité.
        // PAS les services hôte/MAC (faux positifs sur un PC qui a VMware installé).
        var r = new List<string>();
        string hay = "";
        try { using (var k = Registry.LocalMachine.OpenSubKey(@"HARDWARE\DESCRIPTION\System\BIOS"))
            if (k != null) hay = "" + k.GetValue("SystemManufacturer") + " " + k.GetValue("SystemProductName") + " " + k.GetValue("BIOSVendor"); } catch {}
        foreach (var s in new[] {"VMware","VirtualBox","innotek","QEMU","KVM","Xen","Parallels","Bochs","Virtual Machine"})
            if (hay.IndexOf(s, StringComparison.OrdinalIgnoreCase) >= 0) r.Add(s);
        foreach (var sv in new[] {"vmtoolsd","VBoxService","VBoxGuest","qemu-ga","prl_tools"})
            try { using (var k = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services\" + sv)) if (k != null) r.Add("guesttool:" + sv); } catch {}
        return r;
    }

    static Dictionary<string, string> ParseQuery(string url)
    {
        var d = new Dictionary<string, string>();
        int i = url.IndexOf('?');
        if (i < 0) return d;
        foreach (var kv in url.Substring(i + 1).Split('&')) {
            var p = kv.Split(new[] { '=' }, 2);
            if (p.Length == 2) d[p[0]] = Uri.UnescapeDataString(p[1]);
        }
        return d;
    }

    static string Esc(string s) { return (s ?? "").Replace("\\", "\\\\").Replace("\"", "\\\""); }
}
