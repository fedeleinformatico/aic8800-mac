// App nella barra dei menu per usare la chiavetta Wi-Fi 6 AX1800 (AIC8800D80) come seconda scheda.
//
// Non contiene logica Wi-Fi: pilota i programmi in src/ (aic_switch, aic_loadfw, aic_scan,
// aic_wifi). I due che richiedono root vengono lanciati con la finestra standard di macOS per
// la password ("do shell script ... with administrator privileges"). Lo stop di aic_wifi
// (che gira come root) avviene creando run/stop, così non serve una seconda password.

import SwiftUI
import AppKit
import Security

// MARK: - Portachiavi: una password per rete (servizio "Wi-Fi AX1800", account = SSID)

enum Keychain {
    static let service = "Wi-Fi AX1800"
    static func base(_ ssid: String) -> [String: Any] {
        [kSecClass as String: kSecClassGenericPassword, kSecAttrService as String: service, kSecAttrAccount as String: ssid]
    }
    static func get(_ ssid: String) -> String? {
        var q = base(ssid); q[kSecReturnData as String] = true; q[kSecMatchLimit as String] = kSecMatchLimitOne
        var out: AnyObject?
        guard SecItemCopyMatching(q as CFDictionary, &out) == errSecSuccess, let d = out as? Data else { return nil }
        return String(data: d, encoding: .utf8)
    }
    static func set(_ ssid: String, _ pass: String) {
        let data = Data(pass.utf8)
        if SecItemUpdate(base(ssid) as CFDictionary, [kSecValueData as String: data] as CFDictionary) == errSecItemNotFound {
            var q = base(ssid); q[kSecValueData as String] = data
            q[kSecAttrLabel as String] = "Wi-Fi AX1800: \(ssid)"
            SecItemAdd(q as CFDictionary, nil)
        }
    }
    static func delete(_ ssid: String) { SecItemDelete(base(ssid) as CFDictionary) }
}

// MARK: - Percorsi

let projectDir: URL = {
    // l'app sta nella cartella del progetto, accanto a src/
    let parent = Bundle.main.bundleURL.deletingLastPathComponent()
    if FileManager.default.fileExists(atPath: parent.appendingPathComponent("src/aic_wifi").path) { return parent }
    return parent   // app spostata: i programmi non si troveranno e il pannello lo segnalerà
}()
let P = projectDir.path
let fwDir = "riferimento/aic8800d80/fw/aic8800D80"

// MARK: - Esecuzione comandi

@discardableResult
func sh(_ cmd: String) -> (code: Int32, out: String) {
    let p = Process()
    p.executableURL = URL(fileURLWithPath: "/bin/bash")
    p.arguments = ["-c", cmd]
    p.currentDirectoryURL = projectDir
    let pipe = Pipe(); p.standardOutput = pipe; p.standardError = pipe
    do { try p.run() } catch { return (-1, "\(error)") }
    let data = pipe.fileHandleForReading.readDataToEndOfFile()
    p.waitUntilExit()
    return (p.terminationStatus, String(decoding: data, as: UTF8.self))
}

/// Esegue come amministratore con la finestra password di macOS. nil = ok, altrimenti messaggio d'errore.
func runAsAdmin(_ cmd: String) -> String? {
    let esc = cmd.replacingOccurrences(of: "\\", with: "\\\\").replacingOccurrences(of: "\"", with: "\\\"")
    let src = "do shell script \"\(esc)\" with administrator privileges with prompt \"Wi-Fi AX1800 deve accedere alla chiavetta USB.\""
    var err: NSDictionary?
    NSAppleScript(source: src)?.executeAndReturnError(&err)
    if let err = err {
        if (err[NSAppleScript.errorNumber] as? Int) == -128 { return "Annullato" }
        return (err[NSAppleScript.errorMessage] as? String) ?? "Errore sconosciuto"
    }
    return nil
}

func q(_ s: String) -> String { "'" + s.replacingOccurrences(of: "'", with: "'\\''") + "'" }

// MARK: - Modello

enum Dongle: Equatable { case absent, disk, noFirmware, ready }

struct WifiNet: Identifiable, Hashable {
    var id: String { bssid }
    let ssid, bssid, security: String
    let channel: Int, is5G: Bool, rssi: Int
    var bars: Double { rssi >= -55 ? 1 : rssi >= -67 ? 0.66 : rssi >= -78 ? 0.33 : 0.1 }
    var secured: Bool { security != "aperta" }
    var supported: Bool { security.contains("WPA2") || security.contains("WPA3") }
}

enum Phase: Equatable { case idle, preparing, scanning, connecting(String), connected, disconnecting }

@MainActor
final class Model: ObservableObject {
    @Published var dongle: Dongle = .absent
    @Published var phase: Phase = .idle
    @Published var networks: [WifiNet] = []
    @Published var selected: WifiNet?
    @Published var password = ""
    @Published var error: String?
    @Published var connectedSSID = ""
    @Published var ip = ""
    @Published var iface = ""
    @Published var subnet = ""     // es. 192.168.137.0/24: cosa si raggiunge tramite la chiavetta
    @Published var gateway = ""
    @Published var logLines: [String] = []
    private var timer: Timer?
    private var wifiRunning = false
    private var everScanned = false

    init(preview: Bool = false) {
        if preview { return }
        refresh()
        timer = Timer.scheduledTimer(withTimeInterval: 2, repeats: true) { [weak self] _ in
            Task { @MainActor in self?.refresh() }
        }
    }

    var busy: Bool { if case .idle = phase { return false }; if case .connected = phase { return false }; return true }

    // stato USB da ioreg: le proprietà sono in ordine alfabetico, idProduct prima di idVendor
    nonisolated static func readDongle() -> Dongle {
        let out = sh("/usr/sbin/ioreg -p IOUSB -w0 -l | grep -E '\"idProduct\" =|\"idVendor\" ='").out
        var prod = -1; var found: Dongle = .absent
        for line in out.split(separator: "\n") {
            guard let v = line.split(separator: "=").last.flatMap({ Int($0.trimmingCharacters(in: .whitespaces)) }) else { continue }
            if line.contains("idProduct") { prod = v; continue }
            switch (v, prod) {
            case (0x1111, 0x1111): found = .disk
            case (0xA69C, 0x8D80): found = .noFirmware
            case (0xA69C, 0x8D81): found = .ready
            default: break
            }
        }
        return found
    }

    func refresh() {
        Task.detached {
            let d = Model.readDongle()
            let running = sh("/usr/bin/pgrep -x aic_wifi").code == 0
            let log = (try? String(contentsOfFile: P + "/run/wifi.log", encoding: .utf8)) ?? ""
            await MainActor.run { self.apply(d, running, log) }
        }
    }

    // aic_wifi già in esecuzione prima che l'app la lanciasse (es. dal Terminale): niente log da leggere
    private var wasStartedOutside = false
    private var firstRefresh = true

    private func apply(_ d: Dongle, _ running: Bool, _ log: String) {
        dongle = d
        if firstRefresh { firstRefresh = false; wasStartedOutside = running && log.isEmpty }
        if !running { wasStartedOutside = false }
        let wasRunning = wifiRunning
        wifiRunning = running
        if running || wasRunning { parseLog(log, running: running) }
        if d == .ready && !running && !everScanned && phase == .idle { scan() }
        if d != .ready && !running && phase == .idle { networks = [] ; everScanned = false }
    }

    private func parseLog(_ log: String, running: Bool) {
        let lines = log.split(separator: "\n").map(String.init).filter { !$0.hasPrefix("  ") }
        logLines = Array(lines.suffix(12))
        if !running {
            // se aic_wifi è uscito prima di leggerla, la password usa-e-getta non deve restare su disco
            try? FileManager.default.removeItem(atPath: P + "/run/cred")
            pendingSave = nil
            // processo finito: se c'era un errore lo mostro
            if let bad = lines.last(where: { isError($0) }), phase != .disconnecting { error = bad }
            else if case .connecting = phase {
                // uscito senza un errore riconosciuto (o senza partire): mostro l'ultima riga, mai un silenzio
                error = lines.last.map { "Collegamento interrotto: \($0)" } ?? "Il programma di collegamento non è partito"
            }
            if case .connected = phase {} else if case .connecting = phase {} else if phase != .disconnecting { return }
            phase = .idle; ip = ""; iface = ""; subnet = ""; gateway = ""; everScanned = false
            return
        }
        if let l = lines.last(where: { $0.hasPrefix("rete configurata:") }) {
            // "rete configurata: 192.168.137.2 su utun5 (sottorete ...)"
            let parts = l.split(separator: " ")
            if parts.count > 4 { ip = String(parts[2]); iface = String(parts[4]) }
            // "(sottorete 192.168.137.0/255.255.255.0, gateway 192.168.137.1)"
            if let r = l.range(of: "sottorete ") {
                let s = l[r.upperBound...].prefix { $0 != "," }
                let pieces = s.split(separator: "/")
                if pieces.count == 2 {
                    let bits = pieces[1].split(separator: ".").compactMap { UInt8($0) }.reduce(0) { $0 + $1.nonzeroBitCount }
                    subnet = "\(pieces[0])/\(bits)"
                }
            }
            if let r = l.range(of: "gateway ") { gateway = String(l[r.upperBound...].prefix { $0 != ")" }) }
            phase = .connected; error = nil
            if let (s, p) = pendingSave { Keychain.set(s, p); pendingSave = nil; hasSaved = true }
            return
        }
        if phase == .disconnecting { return }
        if lines.isEmpty && !log.contains("firmware") && wasStartedOutside {
            phase = .connecting("Avviata dal Terminale: chiudila lì con Ctrl+C"); return
        }
        let step: String
        if lines.contains(where: { $0.contains("handshake") && $0.contains("completato") }) { step = "Chiedo l'indirizzo IP…" }
        else if lines.contains(where: { $0.hasPrefix("associato") }) { step = "Scambio le chiavi…" }
        else if lines.contains(where: { $0.hasPrefix("autenticazione WPA3 riuscita") }) { step = "Mi associo…" }
        else if lines.contains(where: { $0.hasPrefix("autenticazione WPA3") }) { step = "Verifico la password (WPA3)…" }
        else if lines.contains(where: { $0.hasPrefix("mi associo") }) { step = "Mi collego…" }
        else if lines.contains(where: { $0.hasPrefix("cerco") }) { step = "Cerco la rete…" }
        else { step = "Avvio la chiavetta…" }
        phase = .connecting(step)
    }

    private func isError(_ l: String) -> Bool {
        ["non trovata", "fallit", "rifiutat", "disconnesso", "errato", "non completato", "manca", "occupata", "nessuna risposta",
         "non valid", "non risponde", "non ha chiesto", "non supportat", "non configuro", "scollegata"].contains { l.contains($0) }
    }

    // MARK: azioni

    func activate() {
        error = nil; phase = .preparing
        let needSwitch = dongle == .disk
        Task.detached {
            var err: String?
            if needSwitch {
                // una sola password: sblocco (root) + firmware.
                // "do shell script ... with administrator privileges" gira fuori dalla sessione
                // dell'utente: lì, dopo il detach, macOS nega l'interfaccia USB ("out of
                // resources"). launchctl asuser lo riporta nella sessione dell'utente (resta root),
                // come sudo dal Terminale, dove lo sblocco funziona.
                err = runAsAdmin("cd \(q(P)) && /bin/launchctl asuser \(getuid()) ./src/aic_switch && ./src/aic_loadfw \(fwDir)")
            } else {
                let r = sh("./src/aic_loadfw \(fwDir)")
                if r.code != 0 { err = r.out.split(separator: "\n").last.map(String.init) ?? "caricamento firmware fallito" }
            }
            try? await Task.sleep(nanoseconds: 3_000_000_000)
            let result = err
            await MainActor.run {
                self.phase = .idle
                if let e = result { self.error = e == "Annullato" ? nil : e }
                self.refresh()
            }
        }
    }

    func scan() {
        guard dongle == .ready, !wifiRunning else { return }
        error = nil; phase = .scanning; everScanned = true
        Task.detached {
            let r = sh("./src/aic_scan")
            let nets = Model.parseScan(r.out)
            await MainActor.run {
                self.phase = .idle
                if r.code != 0 { self.error = "Ricerca reti fallita: stacca e ricollega la chiavetta" }
                self.networks = nets
                if let s = self.selected, !nets.contains(s) { self.selected = nets.first { $0.ssid == s.ssid } }
            }
        }
    }

    nonisolated static func parseScan(_ out: String) -> [WifiNet] {
        var res: [WifiNet] = []; var inTable = false
        for raw in out.split(separator: "\n", omittingEmptySubsequences: false).map(String.init) {
            if raw.hasPrefix("SSID") { inTable = true; continue }
            guard inTable, raw.count > 34 else { if inTable && raw.isEmpty { inTable = false }; continue }
            let ssid = String(raw.prefix(32)).trimmingCharacters(in: .whitespaces)
            let rest = raw.dropFirst(32).split(separator: " ").map(String.init)
            guard rest.count >= 4, ssid != "(nascosta)" else { continue }
            let chParts = rest[1].split(separator: "/")
            res.append(WifiNet(ssid: ssid, bssid: rest[0], security: rest[3...].joined(separator: " "),
                               channel: Int(chParts.first ?? "0") ?? 0, is5G: chParts.last == "5", rssi: Int(rest[2]) ?? -100))
        }
        // una riga per rete (il segnale migliore)
        var best: [String: WifiNet] = [:]
        for n in res where (best[n.ssid]?.rssi ?? -999) < n.rssi { best[n.ssid] = n }
        return best.values.sorted { $0.rssi > $1.rssi }
    }

    @Published var hasSaved = false
    private var pendingSave: (String, String)?

    func select(_ n: WifiNet) {
        selected = n; error = nil
        let saved = Keychain.get(n.ssid)
        hasSaved = saved != nil
        password = saved ?? Model.envPassword(for: n.ssid) ?? ""
    }

    func forget() {
        guard let n = selected else { return }
        Keychain.delete(n.ssid); hasSaved = false; password = ""
    }

    // vecchio .env usato solo come ripiego per la rete che c'era già: l'app non lo scrive più
    nonisolated static func envPassword(for ssid: String) -> String? {
        guard let env = try? String(contentsOfFile: P + "/.env", encoding: .utf8) else { return nil }
        var s: String?, p: String?
        for l in env.split(separator: "\n") {
            if l.hasPrefix("WIFI_SSID=") { s = String(l.dropFirst(10)) }
            if l.hasPrefix("WIFI_PASS=") { p = String(l.dropFirst(10)) }
        }
        return s == ssid ? p : nil
    }

    func connect() {
        guard let n = selected else { return }
        if n.secured && (password.count < 8 || password.count > 63) { error = "La password WPA2 è lunga da 8 a 63 caratteri"; return }
        error = nil; connectedSSID = n.ssid; phase = .connecting("Chiedo la password del Mac…")
        // la password passa ad aic_wifi con un file usa-e-getta (solo per l'utente), che aic_wifi
        // cancella appena letto: mai sulla riga di comando (visibile con ps) né in .env.
        // Nel Portachiavi la salvo solo a connessione riuscita, per non memorizzare password sbagliate.
        try? FileManager.default.createDirectory(atPath: P + "/run", withIntermediateDirectories: true)
        try? FileManager.default.removeItem(atPath: P + "/run/stop")
        try? FileManager.default.removeItem(atPath: P + "/run/wifi.log")
        try? FileManager.default.removeItem(atPath: P + "/run/cred")
        FileManager.default.createFile(atPath: P + "/run/cred", contents: Data("\(n.ssid)\n\(password)\n".utf8),
                                       attributes: [.posixPermissions: 0o600])
        pendingSave = (n.ssid, password)
        Task.detached {
            let err = runAsAdmin("cd \(q(P)) && (./src/aic_wifi -v > run/wifi.log 2>&1 < /dev/null &)")
            await MainActor.run {
                if let err = err {
                    self.phase = .idle; self.error = err == "Annullato" ? nil : err; self.pendingSave = nil
                    try? FileManager.default.removeItem(atPath: P + "/run/cred")
                }
                else { self.wifiRunning = true; self.refresh() }
            }
        }
    }

    func disconnect() {
        phase = .disconnecting
        FileManager.default.createFile(atPath: P + "/run/stop", contents: nil)
    }

    func quit() {
        if wifiRunning { disconnect(); DispatchQueue.main.asyncAfter(deadline: .now() + 1.5) { NSApp.terminate(nil) } }
        else { NSApp.terminate(nil) }
    }
}

// MARK: - Interfaccia

struct StatusDot: View {
    let color: Color
    var body: some View { Circle().fill(color).frame(width: 8, height: 8) }
}

struct NetRow: View {
    let net: WifiNet; let selected: Bool
    var body: some View {
        HStack(spacing: 10) {
            Image(systemName: "wifi", variableValue: net.bars).frame(width: 18)
            VStack(alignment: .leading, spacing: 1) {
                Text(net.ssid).fontWeight(selected ? .semibold : .regular).lineLimit(1)
                Text("\(net.is5G ? "5 GHz" : "2,4 GHz") · canale \(net.channel) · \(net.rssi) dBm")
                    .font(.caption).foregroundStyle(.secondary)
            }
            Spacer()
            if net.secured { Image(systemName: "lock.fill").font(.caption).foregroundStyle(.secondary) }
        }
        .padding(.vertical, 5).padding(.horizontal, 8)
        .background(RoundedRectangle(cornerRadius: 6).fill(selected ? Color.accentColor.opacity(0.18) : .clear))
        .contentShape(Rectangle())
    }
}

struct PanelView: View {
    @ObservedObject var m: Model

    var statusText: (String, Color) {
        switch m.phase {
        case .connected: return ("Connessa a \(m.connectedSSID)", .green)
        case .connecting(let s): return (s, .orange)
        case .disconnecting: return ("Mi scollego…", .orange)
        case .preparing: return ("Attivo la chiavetta…", .orange)
        case .scanning: return ("Cerco le reti…", .blue)
        case .idle:
            switch m.dongle {
            case .absent: return ("Chiavetta non collegata", .gray)
            case .disk, .noFirmware: return ("Chiavetta da attivare", .orange)
            case .ready: return ("Pronta", .blue)
            }
        }
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack(spacing: 8) {
                Image(systemName: "wifi.router").font(.title2)
                VStack(alignment: .leading, spacing: 2) {
                    Text("Wi-Fi AX1800").font(.headline)
                    HStack(spacing: 5) { StatusDot(color: statusText.1); Text(statusText.0).font(.caption).foregroundStyle(.secondary) }
                }
                Spacer()
                if m.busy && m.phase != .disconnecting { ProgressView().controlSize(.small) }
            }
            Divider()
            content
            if let e = m.error {
                Label(e, systemImage: "exclamationmark.triangle.fill").font(.caption).foregroundStyle(.red)
                    .fixedSize(horizontal: false, vertical: true)
            }
            Divider()
            DisclosureGroup("Dettagli") {
                ScrollView {
                    Text(m.logLines.isEmpty ? "Nessun registro" : m.logLines.joined(separator: "\n"))
                        .font(.system(size: 10, design: .monospaced)).foregroundStyle(.secondary)
                        .frame(maxWidth: .infinity, alignment: .leading).textSelection(.enabled)
                }.frame(height: 110)
            }.font(.caption)
            HStack {
                Button("Apri cartella") { NSWorkspace.shared.open(projectDir) }.buttonStyle(.link).font(.caption)
                Spacer()
                Button("Esci") { m.quit() }.keyboardShortcut("q")
            }
        }
        .padding(14).frame(width: 340)
    }

    @ViewBuilder var content: some View {
        switch m.phase {
        case .connected:
            VStack(alignment: .leading, spacing: 6) {
                Label(m.connectedSSID, systemImage: "wifi").font(.title3.weight(.semibold))
                Grid(alignment: .leading, horizontalSpacing: 10, verticalSpacing: 3) {
                    GridRow { Text("Indirizzo").foregroundStyle(.secondary); Text(m.ip).textSelection(.enabled) }
                    GridRow { Text("Rete raggiungibile").foregroundStyle(.secondary); Text(m.subnet).textSelection(.enabled) }
                    GridRow { Text("Gateway").foregroundStyle(.secondary); Text(m.gateway).textSelection(.enabled) }
                    GridRow { Text("Interfaccia").foregroundStyle(.secondary); Text(m.iface) }
                }.font(.callout)
                Text("Dalla chiavetta passa solo il traffico verso questa rete; internet resta sul Wi-Fi del Mac.")
                    .font(.caption).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                Button(role: .destructive) { m.disconnect() } label: { Text("Disconnetti").frame(maxWidth: .infinity) }
                    .controlSize(.large).padding(.top, 4)
            }
        case .connecting, .disconnecting:
            VStack(alignment: .leading, spacing: 8) {
                if !m.connectedSSID.isEmpty { Text(m.connectedSSID).font(.title3.weight(.semibold)) }
                if case .connecting(let step) = m.phase, step.contains("Terminale") {
                    Text("L'app non può fermare un collegamento avviato a mano.").font(.caption).foregroundStyle(.secondary)
                } else {
                    Button("Annulla") { m.disconnect() }.disabled(m.phase == .disconnecting)
                }
            }
        default:
            switch m.dongle {
            case .absent:
                Text("Collega la chiavetta AX1800 a una porta USB del Mac.").foregroundStyle(.secondary)
            case .disk, .noFirmware:
                VStack(alignment: .leading, spacing: 6) {
                    Text("La chiavetta va attivata ogni volta che la colleghi.").font(.callout)
                    Button { m.activate() } label: { Text("Attiva chiavetta").frame(maxWidth: .infinity) }
                        .controlSize(.large).buttonStyle(.borderedProminent).disabled(m.busy)
                    if m.dongle == .disk { Text("Ti verrà chiesta la password del Mac.").font(.caption).foregroundStyle(.secondary) }
                }
            case .ready:
                networkList
            }
        }
    }

    var networkList: some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack {
                Text("Reti disponibili").font(.subheadline.weight(.semibold))
                Spacer()
                Button { m.scan() } label: { Image(systemName: "arrow.clockwise") }
                    .buttonStyle(.borderless).disabled(m.busy).help("Cerca di nuovo")
            }
            if m.networks.isEmpty {
                Text(m.phase == .scanning ? "Ricerca in corso (circa 10 secondi)…" : "Nessuna rete trovata")
                    .font(.callout).foregroundStyle(.secondary).padding(.vertical, 6)
            } else {
                ScrollView {
                    VStack(spacing: 2) {
                        ForEach(m.networks) { n in
                            NetRow(net: n, selected: m.selected == n).onTapGesture { m.select(n) }
                        }
                    }
                }
                // altezza esplicita: nel pannello della barra dei menu una ScrollView con solo maxHeight collassa a zero
                .frame(height: min(CGFloat(m.networks.count) * 48, 220))
            }
            if let sel = m.selected {
                VStack(alignment: .leading, spacing: 6) {
                    if sel.secured {
                        SecureField("Password di \(sel.ssid)", text: $m.password).textFieldStyle(.roundedBorder)
                            .onSubmit { m.connect() }
                        HStack(spacing: 4) {
                            Image(systemName: m.hasSaved ? "key.fill" : "key").font(.caption2)
                            Text(m.hasSaved ? "Salvata nel Portachiavi" : "Verrà salvata nel Portachiavi se la connessione riesce")
                            Spacer()
                            if m.hasSaved { Button("Dimentica") { m.forget() }.buttonStyle(.link) }
                        }.font(.caption).foregroundStyle(.secondary)
                    }
                    if !sel.supported {
                        Text("Rete \(sel.security): sono supportate solo WPA2 e WPA3.")
                            .font(.caption).foregroundStyle(.orange).fixedSize(horizontal: false, vertical: true)
                    }
                    Button { m.connect() } label: { Text("Connetti a \(sel.ssid)").frame(maxWidth: .infinity) }
                        .controlSize(.large).buttonStyle(.borderedProminent).disabled(m.busy || !sel.supported)
                    Text("Ti verrà chiesta la password del Mac.").font(.caption).foregroundStyle(.secondary)
                }.padding(.top, 4)
            }
        }
    }
}

// Solo per le schermate del README: una barra dei menu generica (niente app né dati reali)
// con l'icona dell'app evidenziata e il pannello aperto sotto, come appare sul Mac.
struct MenuBarScene: View {
    let panel: AnyView
    var body: some View {
        ZStack(alignment: .topTrailing) {
            LinearGradient(colors: [Color(red: 0.16, green: 0.22, blue: 0.42), Color(red: 0.45, green: 0.30, blue: 0.55)],
                           startPoint: .topLeading, endPoint: .bottomTrailing)
            VStack(spacing: 0) {
                HStack(spacing: 18) {
                    Image(systemName: "apple.logo")
                    Text("Finder").fontWeight(.bold)
                    Text("Archivio"); Text("Modifica"); Text("Vista")
                    Spacer()
                    Image(systemName: "wifi.circle.fill")
                        .padding(.horizontal, 8).padding(.vertical, 3)
                        .background(RoundedRectangle(cornerRadius: 5).fill(.white.opacity(0.28)))
                    Image(systemName: "battery.75percent")
                    Image(systemName: "wifi")
                    Image(systemName: "magnifyingglass")
                    Image(systemName: "switch.2")
                    Text("gio 11 dic  18:30")
                }
                .font(.system(size: 14)).foregroundStyle(.white)
                .padding(.horizontal, 16).frame(height: 30)
                .background(.black.opacity(0.25))
                Spacer()
            }
            panel
                .frame(width: 340)
                .clipShape(RoundedRectangle(cornerRadius: 12))
                .overlay(RoundedRectangle(cornerRadius: 12).stroke(.white.opacity(0.15)))
                .shadow(color: .black.opacity(0.45), radius: 18, y: 8)
                .padding(.top, 36).padding(.trailing, 131)
        }
        .frame(width: 820, height: 405)
        .environment(\.colorScheme, .dark)
    }
}

// Modalità di prova: "--snapshot <cartella>" disegna il pannello in alcuni stati e salva i PNG.
@MainActor func snapshots(to dir: String) {
    func save(_ name: String, inMenuBar: Bool = false, _ setup: (Model) -> Void) {
        let m = Model(preview: true); setup(m)
        // finestra vera fuori schermo: ImageRenderer non disegna ScrollView e campi AppKit
        let panel = PanelView(m: m).background(Color(nsColor: .windowBackgroundColor))
        let host = inMenuBar ? NSHostingView(rootView: AnyView(MenuBarScene(panel: AnyView(panel))))
                             : NSHostingView(rootView: AnyView(panel))
        let size = host.fittingSize
        let win = NSWindow(contentRect: NSRect(x: -3000, y: -3000, width: size.width, height: size.height),
                           styleMask: .borderless, backing: .buffered, defer: false)
        win.contentView = host
        win.orderFrontRegardless()
        host.layoutSubtreeIfNeeded()
        RunLoop.main.run(until: Date().addingTimeInterval(0.4))
        if let rep = host.bitmapImageRepForCachingDisplay(in: host.bounds) {
            host.cacheDisplay(in: host.bounds, to: rep)
            try? rep.representation(using: .png, properties: [:])?.write(to: URL(fileURLWithPath: dir + "/\(name).png"))
        }
        win.orderOut(nil)
    }
    let nets = Model.parseScan("""
    SSID                              BSSID              CANALE   dBm  SICUREZZA
    Laboratorio                       02:00:00:00:00:01   11/2   -16  WPA2
    Hotspot telefono                  02:00:00:00:00:02    1/2   -38  WPA2/WPA3
    Ufficio 5G                        02:00:00:00:00:03   36/5   -71  WPA3
    (nascosta)                        02:00:00:00:00:04   52/5   -91  WPA2

    4 reti trovate
    """)
    save("0_barra_dei_menu", inMenuBar: true) { $0.dongle = .ready; $0.connectedSSID = "Laboratorio"; $0.ip = "192.168.50.23"; $0.iface = "utun5"; $0.subnet = "192.168.50.0/24"; $0.gateway = "192.168.50.1"; $0.phase = .connected }
    save("1_da_attivare") { $0.dongle = .disk }
    save("2_reti") { $0.dongle = .ready; $0.networks = nets; $0.selected = nets.first; $0.password = "segreto123" }
    save("3_connessione") { $0.dongle = .ready; $0.connectedSSID = "Laboratorio"; $0.phase = .connecting("Verifico la password…") }
    save("4_connessa") { $0.dongle = .ready; $0.connectedSSID = "Laboratorio"; $0.ip = "192.168.50.23"; $0.iface = "utun5"; $0.subnet = "192.168.50.0/24"; $0.gateway = "192.168.50.1"; $0.phase = .connected
        $0.logLines = ["trovata: 02:00:00:00:00:01, 2462 MHz, -16 dBm, WPA2", "associato (ap_idx 0, QoS 1). Handshake WPA2...", "rete configurata: 192.168.50.23 su utun5"] }
    save("5_errore") { $0.dongle = .ready; $0.networks = nets; $0.selected = nets[0]; $0.error = "disconnesso dall'AP (motivo 15): timeout dell'handshake, password sbagliata?" }
}

@main
struct AICWifiApp: App {
    @StateObject private var model = Model()
    init() {
        let a = CommandLine.arguments
        if let i = a.firstIndex(of: "--snapshot"), i + 1 < a.count {
            let dir = a[i + 1]
            // serve un'app avviata perché le finestre si disegnino
            DispatchQueue.main.async { MainActor.assumeIsolated { snapshots(to: dir) }; exit(0) }
        }
    }
    var body: some Scene {
        MenuBarExtra {
            PanelView(m: model)
        } label: {
            Image(systemName: model.phase == .connected ? "wifi.circle.fill" : model.dongle == .absent ? "wifi.slash" : "wifi.circle")
        }
        .menuBarExtraStyle(.window)
    }
}
