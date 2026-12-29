// OnixWinGuard.cs - Native Windows Security & Integrity Guard (C# / .NET x64)
// Compiles cleanly with built-in .NET csc.exe (zero external NuGet packages).
//
// Commands:
//   onix-win-guard.exe --posture            Read-only Windows security posture JSON
//   onix-win-guard.exe --verify-sig <file>  Authenticode & SHA-256 CNG inspection JSON
//   onix-win-guard.exe --version            Prints guard version

using System;
using System.IO;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Security.Principal;
using System.Text;
using Microsoft.Win32;

namespace OnixOS.WinGuard
{
    internal static class Program
    {
        private const string Version = "onix-win-guard/1.1.0 (csharp-net64)";

        private static string JsonEscape(string s)
        {
            if (s == null) return "";
            StringBuilder sb = new StringBuilder(s.Length + 8);
            foreach (char c in s)
            {
                switch (c)
                {
                    case '\\': sb.Append("\\\\"); break;
                    case '"': sb.Append("\\\""); break;
                    case '\n': sb.Append("\\n"); break;
                    case '\r': sb.Append("\\r"); break;
                    case '\t': sb.Append("\\t"); break;
                    default:
                        if (c < 32) sb.AppendFormat("\\u{0:x4}", (int)c);
                        else sb.Append(c);
                        break;
                }
            }
            return sb.ToString();
        }

        private static int ReadRegDword(RegistryKey root, string subKey, string name, int fallback)
        {
            try
            {
                using (RegistryKey key = root.OpenSubKey(subKey, false))
                {
                    if (key == null) return fallback;
                    object val = key.GetValue(name);
                    if (val == null) return fallback;
                    return Convert.ToInt32(val);
                }
            }
            catch
            {
                return fallback;
            }
        }

        private static int RunPosture()
        {
            bool isAdmin = false;
            string user = Environment.UserName ?? "unknown";
            try
            {
                using (WindowsIdentity id = WindowsIdentity.GetCurrent())
                {
                    user = id.Name ?? user;
                    WindowsPrincipal principal = new WindowsPrincipal(id);
                    isAdmin = principal.IsInRole(WindowsBuiltInRole.Administrator);
                }
            }
            catch { }

            int uacEnabled = ReadRegDword(
                Registry.LocalMachine,
                @"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System",
                "EnableLUA",
                -1);

            int fwDomain = ReadRegDword(
                Registry.LocalMachine,
                @"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\DomainProfile",
                "EnableFirewall",
                -1);
            int fwPrivate = ReadRegDword(
                Registry.LocalMachine,
                @"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\StandardProfile",
                "EnableFirewall",
                -1);
            int fwPublic = ReadRegDword(
                Registry.LocalMachine,
                @"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\PublicProfile",
                "EnableFirewall",
                -1);

            int defenderPolicyDisabled = ReadRegDword(
                Registry.LocalMachine,
                @"SOFTWARE\Policies\Microsoft\Windows Defender",
                "DisableAntiSpyware",
                0);
            int defenderRtDisabled = ReadRegDword(
                Registry.LocalMachine,
                @"SOFTWARE\Microsoft\Windows Defender\Real-Time Protection",
                "DisableRealtimeMonitoring",
                0);
            int defenderDisabled = (defenderPolicyDisabled == 1 || defenderRtDisabled == 1) ? 1 : 0;

            int rdpDenied = ReadRegDword(
                Registry.LocalMachine,
                @"SYSTEM\CurrentControlSet\Control\Terminal Server",
                "fDenyTSConnections",
                -1);

            int score = 0;
            int total = 5;
            if (!isAdmin) score++;
            if (uacEnabled == 1) score++;
            if (fwPrivate == 1 && fwPublic == 1) score++;
            if (defenderDisabled == 0) score++;
            if (rdpDenied == 1) score++;

            Console.WriteLine(
                "{" +
                "\"engine\":\"" + JsonEscape(Version) + "\"," +
                "\"os_version\":\"" + JsonEscape(Environment.OSVersion.VersionString) + "\"," +
                "\"is_64bit\":" + (Environment.Is64BitOperatingSystem ? "true" : "false") + "," +
                "\"user\":\"" + JsonEscape(user) + "\"," +
                "\"is_admin\":" + (isAdmin ? "true" : "false") + "," +
                "\"uac_enabled\":" + (uacEnabled == 1 ? "true" : "false") + "," +
                "\"firewall_domain\":" + fwDomain + "," +
                "\"firewall_private\":" + fwPrivate + "," +
                "\"firewall_public\":" + fwPublic + "," +
                "\"defender_policy_disabled\":" + (defenderDisabled == 1 ? "true" : "false") + "," +
                "\"rdp_disabled\":" + (rdpDenied == 1 ? "true" : "false") + "," +
                "\"score\":" + score + "," +
                "\"max_score\":" + total +
                "}"
            );
            return 0;
        }

        private static int RunVerifySig(string path)
        {
            if (string.IsNullOrWhiteSpace(path) || !File.Exists(path))
            {
                Console.WriteLine("{\"ok\":false,\"error\":\"arquivo nao encontrado\"}");
                return 2;
            }
            string fullPath = Path.GetFullPath(path);
            string sha256Hex;
            try
            {
                using (FileStream fs = new FileStream(fullPath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite))
                using (SHA256 sha = SHA256.Create())
                {
                    byte[] hash = sha.ComputeHash(fs);
                    StringBuilder sb = new StringBuilder(64);
                    foreach (byte b in hash) sb.AppendFormat("{0:x2}", b);
                    sha256Hex = sb.ToString();
                }
            }
            catch (Exception ex)
            {
                Console.WriteLine("{\"ok\":false,\"error\":\"" + JsonEscape(ex.Message) + "\"}");
                return 3;
            }

            bool signed = false;
            bool chainTrusted = false;
            string subject = "";
            string issuer = "";
            string thumbprint = "";
            try
            {
                using (X509Certificate cert = X509Certificate.CreateFromSignedFile(fullPath))
                using (X509Certificate2 cert2 = new X509Certificate2(cert))
                {
                    signed = true;
                    subject = cert2.Subject ?? "";
                    issuer = cert2.Issuer ?? "";
                    thumbprint = cert2.Thumbprint ?? "";
                    try { chainTrusted = cert2.Verify(); } catch { chainTrusted = false; }
                }
            }
            catch
            {
                signed = false;
            }

            Console.WriteLine(
                "{" +
                "\"ok\":true," +
                "\"engine\":\"" + JsonEscape(Version) + "\"," +
                "\"path\":\"" + JsonEscape(fullPath) + "\"," +
                "\"sha256\":\"" + sha256Hex + "\"," +
                "\"authenticode_signed\":" + (signed ? "true" : "false") + "," +
                "\"chain_trusted\":" + (chainTrusted ? "true" : "false") + "," +
                "\"subject\":\"" + JsonEscape(subject) + "\"," +
                "\"issuer\":\"" + JsonEscape(issuer) + "\"," +
                "\"thumbprint\":\"" + JsonEscape(thumbprint) + "\"" +
                "}"
            );
            return 0;
        }

        private static int RunSandboxInfo()
        {
            Console.WriteLine(
                "{" +
                "\"ok\":true," +
                "\"engine\":\"" + JsonEscape(Version) + "\"," +
                "\"job_objects_supported\":true," +
                "\"appcontainer_supported\":" + (Environment.OSVersion.Version.Major >= 6 ? "true" : "false") + "," +
                "\"process_mitigations_supported\":" + (Environment.Is64BitOperatingSystem ? "true" : "false") +
                "}"
            );
            return 0;
        }

        private static int Main(string[] args)
        {
            if (args.Length == 0 || args[0] == "--posture")
            {
                return RunPosture();
            }
            if (args[0] == "--version")
            {
                Console.WriteLine(Version);
                return 0;
            }
            if (args[0] == "--sandbox-info")
            {
                return RunSandboxInfo();
            }
            if (args[0] == "--verify-sig" && args.Length >= 2)
            {
                return RunVerifySig(args[1]);
            }
            Console.Error.WriteLine("Uso: onix-win-guard.exe [--posture | --sandbox-info | --verify-sig <arquivo> | --version]");
            return 1;
        }
    }
}
