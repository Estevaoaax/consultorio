# Assinador do Consultório: assina o PDF do Receituário Digital com o certificado ICP-Brasil do médico
# (A1 instalado no Windows ou A3 em token/cartão). Roda escondido no computador do médico e só atende
# o próprio computador (127.0.0.1). A cada receita, o Windows mostra a lista de certificados para o médico
# escolher; no token A3, o próprio token pede o PIN. Nenhum certificado, senha ou PIN passa pelo sistema.
# Formato: PAdES (CMS destacado, SHA-256, atributo signing-certificate-v2), conferível em validar.iti.gov.br.
param([int]$Porta = 47321, [string]$TestePfx = "", [string]$TesteSenha = "")
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Security, System.Windows.Forms
Add-Type -ReferencedAssemblies System.Security, System.Windows.Forms, System.Drawing -TypeDefinition @'
using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Cryptography.Pkcs;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.RegularExpressions;
using System.Windows.Forms;

public static class AssinadorConsultorio {
  public const string VERSAO = "1.0";
  static readonly string[] ORIGENS = { "https://estevaoaax.github.io" };
  static readonly Dictionary<string, Tuple<X509Certificate2, DateTime>> TOKENS = new Dictionary<string, Tuple<X509Certificate2, DateTime>>();
  public static X509Certificate2 TesteCert = null;

  public static void Rodar(int porta) {
    var l = new TcpListener(IPAddress.Loopback, porta);
    l.Start();
    while (true) {
      TcpClient c = null;
      try { c = l.AcceptTcpClient(); Atender(c); }
      catch (Exception) { }
      finally { if (c != null) try { c.Close(); } catch { } }
    }
  }

  static void Atender(TcpClient c) {
    c.ReceiveTimeout = 15000; c.SendTimeout = 15000;
    var s = c.GetStream();
    var cab = new MemoryStream(); int b; int fim = 0;
    while (fim < 4 && (b = s.ReadByte()) >= 0) {
      cab.WriteByte((byte)b);
      fim = (b == '\r' || b == '\n') ? fim + 1 : 0;
      if (cab.Length > 65536) return;
    }
    var linhas = Encoding.ASCII.GetString(cab.ToArray()).Split(new[] { "\r\n" }, StringSplitOptions.None);
    var req = linhas[0].Split(' ');
    if (req.Length < 2) return;
    string metodo = req[0], rota = req[1];
    var h = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
    foreach (var ln in linhas.Skip(1)) { int i = ln.IndexOf(':'); if (i > 0) h[ln.Substring(0, i).Trim()] = ln.Substring(i + 1).Trim(); }
    string origem = h.ContainsKey("Origin") ? h["Origin"] : "";
    bool origemOk = ORIGENS.Contains(origem) || (TesteCert != null && (origem == "null" || Regex.IsMatch(origem, @"^http://(localhost|127\.0\.0\.1)(:\d+)?$")));
    int tam = h.ContainsKey("Content-Length") ? int.Parse(h["Content-Length"]) : 0;
    if (tam > 20 * 1024 * 1024) { Responder(s, 413, origem, origemOk, "{\"erro\":\"Arquivo grande demais.\"}"); return; }
    var corpo = new byte[tam]; int lido = 0;
    while (lido < tam) { int n = s.Read(corpo, lido, tam - lido); if (n <= 0) break; lido += n; }
    if (metodo == "OPTIONS") { Responder(s, 204, origem, origemOk, null); return; }
    if (!origemOk) { Responder(s, 403, origem, false, "{\"erro\":\"Origem não autorizada.\"}"); return; }
    string json;
    try {
      if (rota.StartsWith("/status")) json = "{\"ok\":true,\"versao\":\"" + VERSAO + "\"}";
      else if (rota.StartsWith("/certificado") && metodo == "POST") json = EscolherCertificado(Encoding.UTF8.GetString(corpo));
      else if (rota.StartsWith("/assinar") && metodo == "POST") json = Assinar(Encoding.UTF8.GetString(corpo));
      else { Responder(s, 404, origem, true, "{\"erro\":\"Rota desconhecida.\"}"); return; }
    } catch (CryptographicException e) {
      json = "{\"erro\":" + Js("A assinatura não foi feita: " + e.Message.Trim()) + "}";
    } catch (Exception e) {
      json = "{\"erro\":" + Js(e.Message.Trim()) + "}";
    }
    Responder(s, 200, origem, true, json);
  }

  static void Responder(Stream s, int cod, string origem, bool ok, string json) {
    var sb = new StringBuilder();
    sb.Append("HTTP/1.1 " + cod + " " + (cod == 200 ? "OK" : cod == 204 ? "No Content" : "Erro") + "\r\n");
    if (ok && origem != "") {
      sb.Append("Access-Control-Allow-Origin: " + origem + "\r\n");
      sb.Append("Access-Control-Allow-Methods: GET, POST, OPTIONS\r\n");
      sb.Append("Access-Control-Allow-Headers: Content-Type\r\n");
      sb.Append("Access-Control-Allow-Private-Network: true\r\n");
      sb.Append("Vary: Origin\r\n");
    }
    var dados = json == null ? new byte[0] : Encoding.UTF8.GetBytes(json);
    if (json != null) sb.Append("Content-Type: application/json; charset=utf-8\r\n");
    sb.Append("Content-Length: " + dados.Length + "\r\nConnection: close\r\nCache-Control: no-store\r\n\r\n");
    var cb = Encoding.ASCII.GetBytes(sb.ToString());
    s.Write(cb, 0, cb.Length); s.Write(dados, 0, dados.Length); s.Flush();
  }

  static string Js(string x) {
    if (x == null) return "null";
    var sb = new StringBuilder("\"");
    foreach (char ch in x) {
      if (ch == '"' || ch == '\\') sb.Append('\\').Append(ch);
      else if (ch < 32) sb.Append("\\u" + ((int)ch).ToString("x4"));
      else sb.Append(ch);
    }
    return sb.Append('"').ToString();
  }

  static string CampoJson(string json, string nome) {
    var m = Regex.Match(json, "\"" + nome + "\"\\s*:\\s*\"((?:[^\"\\\\]|\\\\.)*)\"");
    if (!m.Success) return null;
    try { return Regex.Unescape(m.Groups[1].Value); } catch { return m.Groups[1].Value; }
  }

  /* certificados de pessoa com chave privada, dentro da validade e que servem para assinar */
  static X509Certificate2Collection Candidatos() {
    var st = new X509Store(StoreName.My, StoreLocation.CurrentUser);
    st.Open(OpenFlags.ReadOnly | OpenFlags.OpenExistingOnly);
    var r = new X509Certificate2Collection();
    foreach (var c in st.Certificates) {
      if (!c.HasPrivateKey || DateTime.Now < c.NotBefore || DateTime.Now > c.NotAfter) continue;
      var ku = c.Extensions.OfType<X509KeyUsageExtension>().FirstOrDefault();
      if (ku != null && (ku.KeyUsages & (X509KeyUsageFlags.DigitalSignature | X509KeyUsageFlags.NonRepudiation)) == 0) continue;
      r.Add(c);
    }
    st.Close();
    return r;
  }

  static string EscolherCertificado(string json) {
    /* o que vai ser assinado aparece na janela do Windows, para a médica conferir antes de escolher o certificado */
    string resumo = CampoJson(json ?? "", "resumo");
    if (string.IsNullOrWhiteSpace(resumo)) resumo = "Receita";
    if (resumo.Length > 160) resumo = resumo.Substring(0, 160) + "…";
    X509Certificate2 cert;
    if (TesteCert != null) cert = TesteCert;
    else {
      var lista = Candidatos();
      if (lista.Count == 0) return "{\"erro\":\"Nenhum certificado digital encontrado neste computador. No A3, confira se o token ou cartão está conectado e o programa dele instalado. No A1, confira se o certificado foi instalado no Windows.\"}";
      using (var dono = new Form { TopMost = true, ShowInTaskbar = false, StartPosition = FormStartPosition.CenterScreen, Width = 1, Height = 1, Opacity = 0 }) {
        dono.Show(); dono.Activate();
        var esc = X509Certificate2UI.SelectFromCollection(lista, "Receituário Digital", "Vai assinar: " + resumo + "\n\nEscolha o seu certificado digital. Se não reconhece este pedido, clique em Cancelar.", X509SelectionFlag.SingleSelection, dono.Handle);
        dono.Close();
        if (esc.Count == 0) return "{\"cancelado\":true}";
        cert = esc[0];
      }
    }
    lock (TOKENS) {
      foreach (var k in TOKENS.Where(t => t.Value.Item2 < DateTime.Now).Select(t => t.Key).ToList()) TOKENS.Remove(k);
      var tk = Guid.NewGuid().ToString("N");
      TOKENS[tk] = Tuple.Create(cert, DateTime.Now.AddMinutes(3));
      string cpf = CpfIcp(cert);
      return "{\"token\":\"" + tk + "\",\"nome\":" + Js(cert.GetNameInfo(X509NameType.SimpleName, false)) +
        ",\"cpf\":" + Js(cpf) + ",\"emissor\":" + Js(cert.GetNameInfo(X509NameType.SimpleName, true)) +
        ",\"icp\":" + (EhIcpBrasil(cert) ? "true" : "false") +
        ",\"validade\":\"" + cert.NotAfter.ToString("yyyy-MM-dd") + "\"}";
    }
  }

  /* CPF do titular no certificado ICP-Brasil de pessoa física (OID 2.16.76.1.3.1: 8 dígitos de nascimento + 11 do CPF) */
  static string CpfIcp(X509Certificate2 c) {
    foreach (var e in c.Extensions) {
      if (e.Oid.Value != "2.5.29.17") continue;
      var raw = e.RawData; var oid = new byte[] { 0x06, 0x05, 0x60, 0x4C, 0x01, 0x03, 0x01 };
      for (int i = 0; i + oid.Length < raw.Length; i++) {
        bool ok = true; for (int j = 0; j < oid.Length; j++) if (raw[i + j] != oid[j]) { ok = false; break; }
        if (!ok) continue;
        var resto = Encoding.ASCII.GetString(raw, i + oid.Length, Math.Min(40, raw.Length - i - oid.Length));
        var m = Regex.Match(resto, @"\d{19}");
        if (m.Success) return m.Value.Substring(8, 11);
      }
    }
    return null;
  }

  /* ICP-Brasil de verdade: a cadeia fecha, confiada pelo Windows, numa raiz "Autoridade Certificadora Raiz Brasileira" */
  static bool EhIcpBrasil(X509Certificate2 c) {
    try {
      var ch = new X509Chain();
      ch.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
      bool ok = ch.Build(c);
      var raiz = ch.ChainElements[ch.ChainElements.Count - 1].Certificate;
      return ok && ch.ChainElements.Count > 1 && raiz.Subject.Contains("Autoridade Certificadora Raiz Brasileira");
    } catch { return false; }
  }

  static List<X509Certificate2> Cadeia(X509Certificate2 c) {
    var ch = new X509Chain();
    ch.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
    ch.ChainPolicy.VerificationFlags = X509VerificationFlags.AllowUnknownCertificateAuthority;
    try { ch.Build(c); } catch { }
    return ch.ChainElements.Cast<X509ChainElement>().Select(x => x.Certificate).ToList();
  }

  static string Assinar(string json) {
    string tk = CampoJson(json, "token"), b64 = CampoJson(json, "conteudo");
    if (tk == null || b64 == null) return "{\"erro\":\"Pedido incompleto.\"}";
    X509Certificate2 cert;
    lock (TOKENS) {
      if (!TOKENS.ContainsKey(tk) || TOKENS[tk].Item2 < DateTime.Now) return "{\"erro\":\"A escolha do certificado expirou. Clique de novo em Assinar digitalmente.\"}";
      cert = TOKENS[tk].Item1; TOKENS.Remove(tk);
    }
    var conteudo = Convert.FromBase64String(b64);
    var cms = new SignedCms(new ContentInfo(conteudo), true);
    var sig = new CmsSigner(SubjectIdentifierType.IssuerAndSerialNumber, cert);
    sig.DigestAlgorithm = new Oid("2.16.840.1.101.3.4.2.1");
    sig.IncludeOption = X509IncludeOption.WholeChain;
    sig.SignedAttributes.Add(new AsnEncodedData(new Oid("1.2.840.113549.1.9.16.2.47"), SigningCertificateV2(cert)));
    cms.ComputeSignature(sig, false);
    return "{\"cms\":\"" + Convert.ToBase64String(cms.Encode()) + "\"}";
  }

  /* ---- DER mínimo para o atributo signing-certificate-v2 (RFC 5035), exigido no PAdES ---- */
  static byte[] Tlv(byte tag, params byte[][] partes) {
    var v = partes.SelectMany(x => x).ToArray(); var m = new MemoryStream(); m.WriteByte(tag);
    if (v.Length < 128) m.WriteByte((byte)v.Length);
    else { var l = BitConverter.GetBytes(v.Length).Reverse().SkipWhile(x => x == 0).ToArray(); m.WriteByte((byte)(0x80 | l.Length)); m.Write(l, 0, l.Length); }
    m.Write(v, 0, v.Length); return m.ToArray();
  }
  static byte[] SigningCertificateV2(X509Certificate2 c) {
    byte[] hash; using (var sh = SHA256.Create()) hash = sh.ComputeHash(c.RawData);
    var serie = c.GetSerialNumber().Reverse().ToArray();
    if ((serie[0] & 0x80) != 0) serie = new byte[] { 0 }.Concat(serie).ToArray();
    var emissor = Tlv(0x30, Tlv(0xA4, c.IssuerName.RawData));
    var issuerSerial = Tlv(0x30, emissor, Tlv(0x02, serie));
    var essCertIdV2 = Tlv(0x30, Tlv(0x04, hash), issuerSerial);
    return Tlv(0x30, Tlv(0x30, essCertIdV2));
  }

  /* modo de teste: certificado autoassinado em memória, sem janela (só para conferir o formato) */
  public static void UsarTeste(string pfx, string senha) {
    TesteCert = new X509Certificate2(pfx, senha, X509KeyStorageFlags.Exportable);
  }
}
'@
if ($TestePfx) { [AssinadorConsultorio]::UsarTeste($TestePfx, $TesteSenha) }
try { [AssinadorConsultorio]::Rodar($Porta) } catch { exit 1 }
