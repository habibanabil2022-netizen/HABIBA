import sys
import os
import json
import hashlib
import shutil
from datetime import datetime

from PyQt5.QtWidgets import (
    QApplication, QWidget, QVBoxLayout, QHBoxLayout, QPushButton,
    QLabel, QFileDialog, QTableWidget, QTableWidgetItem, QProgressBar,
    QHeaderView, QMessageBox, QCheckBox
)
from PyQt5.QtCore import Qt, QThread, pyqtSignal
from PyQt5.QtGui import QFont, QColor

HASH_DB_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "malware_hashes.json")
QUARANTINE_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "quarantaine")


def charger_base_hashes():
    """Charge la base de hashes malveillants depuis le fichier JSON."""
    if not os.path.exists(HASH_DB_PATH):
        return {}
    try:
        with open(HASH_DB_PATH, "r", encoding="utf-8") as f:
            data = json.load(f)
        return data.get("hashes", {})
    except Exception:
        return {}


def calculer_sha256(chemin_fichier):
    """Calcule le SHA256 d'un fichier par blocs (évite de charger de gros fichiers en RAM)."""
    sha256 = hashlib.sha256()
    try:
        with open(chemin_fichier, "rb") as f:
            for bloc in iter(lambda: f.read(65536), b""):
                sha256.update(bloc)
        return sha256.hexdigest()
    except (PermissionError, FileNotFoundError, OSError):
        return None


class ScanThread(QThread):
    """Thread séparé pour scanner sans geler l'interface."""
    progression = pyqtSignal(int, int)          # (fichiers traités, total)
    fichier_analyse = pyqtSignal(str)            # chemin en cours
    resultat_trouve = pyqtSignal(str, str, str)  # chemin, hash, nom_menace
    scan_termine = pyqtSignal(int, int)          # total_fichiers, total_menaces

    def __init__(self, dossier, base_hashes):
        super().__init__()
        self.dossier = dossier
        self.base_hashes = base_hashes
        self._arret_demande = False

    def run(self):
        # Construction de la liste des fichiers
        tous_fichiers = []
        for racine, _, fichiers in os.walk(self.dossier):
            for nom in fichiers:
                tous_fichiers.append(os.path.join(racine, nom))

        total = len(tous_fichiers)
        menaces_trouvees = 0

        for i, chemin in enumerate(tous_fichiers, 1):
            if self._arret_demande:
                break

            self.fichier_analyse.emit(chemin)
            empreinte = calculer_sha256(chemin)

            if empreinte and empreinte in self.base_hashes:
                menaces_trouvees += 1
                self.resultat_trouve.emit(chemin, empreinte, self.base_hashes[empreinte])

            self.progression.emit(i, total)

        self.scan_termine.emit(total, menaces_trouvees)

    def arreter(self):
        self._arret_demande = True


class CleanSweep(QWidget):
    def __init__(self):
        super().__init__()
        self.dossier_cible = ""
        self.base_hashes = charger_base_hashes()
        self.menaces = []  # liste de dicts: chemin, hash, nom
        self.thread_scan = None
        self.init_ui()

    def init_ui(self):
        self.setWindowTitle("CleanSweep — Analyseur de Sécurité")
        self.setMinimumSize(780, 560)
        self.setStyleSheet("""
            QWidget {
                background-color: #14141f;
                color: #e6e6e6;
                font-family: 'Segoe UI', Arial;
            }
            QPushButton {
                background-color: #2d2d44;
                color: white;
                border: none;
                border-radius: 8px;
                padding: 10px 16px;
                font-size: 13px;
            }
            QPushButton:hover { background-color: #3d3d5c; }
            QPushButton:disabled { background-color: #24243a; color: #666; }
            QTableWidget {
                background-color: #1c1c2b;
                border-radius: 8px;
                gridline-color: #2d2d44;
            }
            QHeaderView::section {
                background-color: #2d2d44;
                color: white;
                padding: 6px;
                border: none;
            }
            QProgressBar {
                border-radius: 6px;
                background-color: #1c1c2b;
                text-align: center;
                color: white;
                height: 20px;
            }
            QProgressBar::chunk {
                background-color: #27ae60;
                border-radius: 6px;
            }
        """)

        layout = QVBoxLayout()
        layout.setContentsMargins(20, 20, 20, 20)
        layout.setSpacing(12)

        # Titre
        titre = QLabel("🛡️  CleanSweep")
        titre.setFont(QFont("Segoe UI", 22, QFont.Bold))
        sous_titre = QLabel(f"Vérification SHA256 — {len(self.base_hashes)} signature(s) en base")
        sous_titre.setStyleSheet("color: #888;")
        layout.addWidget(titre)
        layout.addWidget(sous_titre)

        # Sélection dossier
        ligne_dossier = QHBoxLayout()
        self.label_dossier = QLabel("Aucun dossier sélectionné")
        self.label_dossier.setStyleSheet("color: #aaa; font-style: italic;")
        btn_parcourir = QPushButton("📁 Choisir un dossier")
        btn_parcourir.clicked.connect(self.choisir_dossier)
        ligne_dossier.addWidget(btn_parcourir)
        ligne_dossier.addWidget(self.label_dossier, 1)
        layout.addLayout(ligne_dossier)

        # Boutons d'action
        ligne_actions = QHBoxLayout()
        self.btn_scanner = QPushButton("🔍 Lancer l'analyse")
        self.btn_scanner.clicked.connect(self.lancer_scan)
        self.btn_scanner.setEnabled(False)
        self.btn_scanner.setStyleSheet("background-color: #2980b9;")

        self.btn_arreter = QPushButton("⏹ Arrêter")
        self.btn_arreter.clicked.connect(self.arreter_scan)
        self.btn_arreter.setEnabled(False)

        self.btn_nettoyer = QPushButton("🗑️ Mettre en quarantaine")
        self.btn_nettoyer.clicked.connect(self.mettre_en_quarantaine)
        self.btn_nettoyer.setEnabled(False)
        self.btn_nettoyer.setStyleSheet("background-color: #c0392b;")

        ligne_actions.addWidget(self.btn_scanner)
        ligne_actions.addWidget(self.btn_arreter)
        ligne_actions.addWidget(self.btn_nettoyer)
        layout.addLayout(ligne_actions)

        # Barre de progression
        self.barre_progression = QProgressBar()
        self.barre_progression.setValue(0)
        layout.addWidget(self.barre_progression)

        self.label_statut = QLabel("Prêt.")
        self.label_statut.setStyleSheet("color: #888; font-size: 12px;")
        layout.addWidget(self.label_statut)

        # Tableau des résultats
        self.tableau = QTableWidget(0, 4)
        self.tableau.setHorizontalHeaderLabels(["Fichier", "SHA256", "Menace détectée", "Sélectionner"])
        self.tableau.horizontalHeader().setSectionResizeMode(0, QHeaderView.Stretch)
        self.tableau.horizontalHeader().setSectionResizeMode(1, QHeaderView.ResizeToContents)
        self.tableau.horizontalHeader().setSectionResizeMode(2, QHeaderView.ResizeToContents)
        self.tableau.horizontalHeader().setSectionResizeMode(3, QHeaderView.ResizeToContents)
        layout.addWidget(self.tableau, 1)

        self.setLayout(layout)

    # ---------- Actions ----------

    def choisir_dossier(self):
        dossier = QFileDialog.getExistingDirectory(self, "Choisir un dossier à analyser")
        if dossier:
            self.dossier_cible = dossier
            self.label_dossier.setText(dossier)
            self.label_dossier.setStyleSheet("color: #e6e6e6;")
            self.btn_scanner.setEnabled(True)

    def lancer_scan(self):
        if not self.dossier_cible:
            return

        if not self.base_hashes:
            QMessageBox.warning(
                self, "Base vide",
                f"Aucune signature chargée depuis :\n{HASH_DB_PATH}\n\n"
                "Ajoute des hashes SHA256 dans ce fichier JSON pour pouvoir détecter des menaces."
            )
            return

        self.tableau.setRowCount(0)
        self.menaces = []
        self.btn_nettoyer.setEnabled(False)
        self.btn_scanner.setEnabled(False)
        self.btn_arreter.setEnabled(True)
        self.barre_progression.setValue(0)

        self.thread_scan = ScanThread(self.dossier_cible, self.base_hashes)
        self.thread_scan.progression.connect(self.maj_progression)
        self.thread_scan.fichier_analyse.connect(self.maj_statut_fichier)
        self.thread_scan.resultat_trouve.connect(self.ajouter_menace)
        self.thread_scan.scan_termine.connect(self.scan_fini)
        self.thread_scan.start()

    def arreter_scan(self):
        if self.thread_scan:
            self.thread_scan.arreter()
            self.label_statut.setText("Arrêt demandé…")

    def maj_progression(self, fait, total):
        if total > 0:
            self.barre_progression.setValue(int(fait / total * 100))

    def maj_statut_fichier(self, chemin):
        nom = os.path.basename(chemin)
        self.label_statut.setText(f"Analyse : {nom}")

    def ajouter_menace(self, chemin, empreinte, nom_menace):
        ligne = self.tableau.rowCount()
        self.tableau.insertRow(ligne)

        item_chemin = QTableWidgetItem(chemin)
        item_hash = QTableWidgetItem(empreinte[:16] + "…")
        item_hash.setToolTip(empreinte)
        item_menace = QTableWidgetItem(nom_menace)
        item_menace.setForeground(QColor("#e74c3c"))

        case = QTableWidgetItem()
        case.setFlags(Qt.ItemIsUserCheckable | Qt.ItemIsEnabled)
        case.setCheckState(Qt.Checked)

        self.tableau.setItem(ligne, 0, item_chemin)
        self.tableau.setItem(ligne, 1, item_hash)
        self.tableau.setItem(ligne, 2, item_menace)
        self.tableau.setItem(ligne, 3, case)

        self.menaces.append({"chemin": chemin, "hash": empreinte, "nom": nom_menace})

    def scan_fini(self, total_fichiers, total_menaces):
        self.btn_scanner.setEnabled(True)
        self.btn_arreter.setEnabled(False)
        self.barre_progression.setValue(100)

        if total_menaces > 0:
            self.btn_nettoyer.setEnabled(True)
            self.label_statut.setText(
                f"Terminé — {total_fichiers} fichier(s) analysé(s), "
                f"⚠️ {total_menaces} menace(s) détectée(s)."
            )
        else:
            self.label_statut.setText(
                f"Terminé — {total_fichiers} fichier(s) analysé(s). Aucune menace détectée. ✅"
            )

    def mettre_en_quarantaine(self):
        lignes_selectionnees = []
        for ligne in range(self.tableau.rowCount()):
            case = self.tableau.item(ligne, 3)
            if case and case.checkState() == Qt.Checked:
                lignes_selectionnees.append(ligne)

        if not lignes_selectionnees:
            QMessageBox.information(self, "Rien à faire", "Aucun fichier sélectionné.")
            return

        reponse = QMessageBox.question(
            self, "Confirmation",
            f"Déplacer {len(lignes_selectionnees)} fichier(s) vers le dossier de quarantaine ?\n\n"
            f"({QUARANTINE_DIR})",
            QMessageBox.Yes | QMessageBox.No
        )
        if reponse != QMessageBox.Yes:
            return

        os.makedirs(QUARANTINE_DIR, exist_ok=True)
        deplaces, erreurs = 0, 0

        for ligne in lignes_selectionnees:
            chemin = self.tableau.item(ligne, 0).text()
            try:
                horodatage = datetime.now().strftime("%Y%m%d_%H%M%S")
                nom_dest = f"{horodatage}_{os.path.basename(chemin)}"
                shutil.move(chemin, os.path.join(QUARANTINE_DIR, nom_dest))
                deplaces += 1
            except Exception:
                erreurs += 1

        QMessageBox.information(
            self, "Quarantaine terminée",
            f"{deplaces} fichier(s) déplacé(s) avec succès.\n"
            f"{erreurs} erreur(s)." if erreurs else f"{deplaces} fichier(s) déplacé(s) avec succès."
        )
        self.lancer_scan() if self.dossier_cible else None


def main():
    app = QApplication(sys.argv)
    fenetre = CleanSweep()
    fenetre.show()
    sys.exit(app.exec_())


if __name__ == "__main__":
    main()
