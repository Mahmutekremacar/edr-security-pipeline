#!/bin/bash

# =============================================================================
# SETUP.SH - Venv-basiertes Setup für das Audit Log Framework
# =============================================================================

# Stoppt das Skript sofort bei Fehlern
set -e

echo "🚀 Starte Installation des Frameworks..."

# 1. Sicherheitscheck
if [ "$EUID" -ne 0 ]; then
  echo "❌ Fehler: Bitte führe dieses Skript als Root aus (sudo ./setup.sh)"
  exit 1
fi

# 2. System-Pakete installieren (apt update & auditd & venv-Modul)
echo "📦 Aktualisiere Paketlisten und installiere System-Tools..."
apt-get update -y
apt-get install -y auditd python3 python3-venv

# 3. Audit-Regeln erstellen
echo "🛡️ Richte Audit-Regeln ein..."
cat <<EOF > /etc/audit/rules.d/99-framework.rules
# Alte Regeln löschen
-D
# Puffer setzen
-b 8192
# Fehler-Modus
-f 1

# Pipeline Regeln
-w /etc/passwd -p wa -k user_modifications
-w /usr/bin/sudo -p x -k privilege_escalation
-w /etc/audit/ -p wa -k audit_config_changes
EOF

# Alte Standard-Regeln deaktivieren (falls vorhanden), um Konflikte zu vermeiden
if [ -f "/etc/audit/rules.d/audit.rules" ]; then
    echo "🧹 Deaktiviere alte Standard-Regeln..."
    mv /etc/audit/rules.d/audit.rules /etc/audit/rules.d/audit.rules.bak
fi

# 4. Regeln laden & Dienst aktivieren
echo "🔄 Lade Regeln und aktiviere Audit-Daemon..."
augenrules --load
systemctl enable --now auditd

# 5. Venv einrichten
echo "🐍 Erstelle virtuelle Python-Umgebung (venv)..."
# Erstellt den Ordner "venv" im aktuellen Verzeichnis
python3 -m venv venv

# 6. Dependencies über Pip installieren
echo "📥 Installiere Abhängigkeiten aus requirements.txt..."
# WICHTIG: Wir rufen gezielt das pip aus dem venv auf!
./venv/bin/pip install -r ../requirements.txt

# 7. Ausführungsrechte für eventuelle Skripte setzen
if [ -f "audit_to_json.py" ]; then
    chmod +x audit_to_json.py
fi

echo "==========================================================================="
echo "✅ Setup erfolgreich abgeschlossen! Alles ist isoliert und einsatzbereit."
echo "==========================================================================="

