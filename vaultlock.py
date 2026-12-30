import sys
import os
import json
from PyQt6.QtWidgets import (
    QApplication, QMainWindow, QWidget, QVBoxLayout, QHBoxLayout,
    QLabel, QLineEdit, QPushButton, QTableWidget, QTableWidgetItem,
    QMessageBox, QDialog, QFormLayout, QHeaderView
)
from PyQt6.QtCore import Qt
from vaultlock_core import derive_key, Fernet

class PasswordDialog(QDialog):
    def __init__(self, parent=None, title="", username="", password="", notes=""):
        super().__init__(parent)
        self.setWindowTitle("Vault Entry")
        self.setMinimumWidth(350)
        
        layout = QFormLayout(self)
        
        self.title_input = QLineEdit(title)
        self.username_input = QLineEdit(username)
        self.password_input = QLineEdit(password)
        self.password_input.setEchoMode(QLineEdit.EchoMode.Password)
        self.notes_input = QLineEdit(notes)
        
        layout.addRow("Title:", self.title_input)
        layout.addRow("Username:", self.username_input)
        layout.addRow("Password:", self.password_input)
        layout.addRow("Notes:", self.notes_input)
        
        btn_layout = QHBoxLayout()
        self.save_btn = QPushButton("Save")
        self.cancel_btn = QPushButton("Cancel")
        
        self.save_btn.clicked.connect(self.accept)
        self.cancel_btn.clicked.connect(self.reject)
        
        btn_layout.addWidget(self.save_btn)
        btn_layout.addWidget(self.cancel_btn)
        layout.addRow(btn_layout)

    def get_data(self):
        return {
            "title": self.title_input.text(),
            "username": self.username_input.text(),
            "password": self.password_input.text(),
            "notes": self.notes_input.text()
        }

class VaultWindow(QMainWindow):
    def __init__(self, master_key, vault_file="vault.enc"):
        super().__init__()
        self.master_key = master_key
        self.vault_file = vault_file
        self.entries = []
        
        self.setWindowTitle("VaultLock Local - Secure Password Manager")
        self.setMinimumSize(700, 450)
        
        central_widget = QWidget()
        self.setCentralWidget(central_widget)
        main_layout = QVBoxLayout(central_widget)
        
        # Header / Status
        header_layout = QHBoxLayout()
        self.status_label = QLabel("Vault Unlocked Successfully")
        self.status_label.setStyleSheet("font-weight: bold; color: #2e7d32;")
        header_layout.addWidget(self.status_label)
        main_layout.addLayout(header_layout)
        
        # Table
        self.table = QTableWidget()
        self.table.setColumnCount(4)
        self.table.setHorizontalHeaderLabels(["Title", "Username", "Password", "Notes"])
        self.table.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Stretch)
        self.table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        main_layout.addWidget(self.table)
        
        # Buttons
        btn_layout = QHBoxLayout()
        self.add_btn = QPushButton("Add Entry")
        self.edit_btn = QPushButton("Edit Entry")
        self.delete_btn = QPushButton("Delete Entry")
        self.save_vault_btn = QPushButton("Save Vault")
        
        self.add_btn.clicked.connect(self.add_entry)
        self.edit_btn.clicked.connect(self.edit_entry)
        self.delete_btn.clicked.connect(self.delete_entry)
        self.save_vault_btn.clicked.connect(self.save_vault)
        
        btn_layout.addWidget(self.add_btn)
        btn_layout.addWidget(self.edit_btn)
        btn_layout.addWidget(self.delete_btn)
        btn_layout.addWidget(self.save_vault_btn)
        main_layout.addLayout(btn_layout)
        
        self.load_vault()
        self.populate_table()

    def load_vault(self):
        if not os.path.exists(self.vault_file):
            self.entries = []
            return
        try:
            with open(self.vault_file, "rb") as f:
                content = f.read()
            if not content:
                self.entries = []
                return
            salt = content[:16]
            encrypted_data = content[16:]
            fernet = Fernet(self.master_key)
            decrypted_data = fernet.decrypt(encrypted_data)
            self.entries = json.loads(decrypted_data.decode())
        except Exception as e:
            QMessageBox.critical(self, "Error", f"Failed to decrypt vault: {e}")
            self.entries = []

    def save_vault(self):
        try:
            salt = os.urandom(16)
            fernet = Fernet(self.master_key)
            data_str = json.dumps(self.entries)
            encrypted_data = fernet.encrypt(data_str.encode())
            with open(self.vault_file, "wb") as f:
                f.write(salt + encrypted_data)
            QMessageBox.information(self, "Success", "Vault saved securely!")
        except Exception as e:
            QMessageBox.critical(self, "Error", f"Failed to save vault: {e}")

    def populate_table(self):
        self.table.setRowCount(len(self.entries))
        for row, entry in enumerate(self.entries):
            self.table.setItem(row, 0, QTableWidgetItem(entry.get("title", "")))
            self.table.setItem(row, 1, QTableWidgetItem(entry.get("username", "")))
            
            pwd_item = QTableWidgetItem("••••••••")
            pwd_item.setData(Qt.ItemDataRole.UserRole, entry.get("password", ""))
            self.table.setItem(row, 2, pwd_item)
            
            self.table.setItem(row, 3, QTableWidgetItem(entry.get("notes", "")))

    def add_entry(self):
        dialog = PasswordDialog(self)
        if dialog.exec():
            data = dialog.get_data()
            if not data["title"]:
                QMessageBox.warning(self, "Warning", "Title cannot be empty!")
                return
            self.entries.append(data)
            self.populate_table()

    def edit_entry(self):
        selected = self.table.currentRow()
        if selected < 0 or selected >= len(self.entries):
            QMessageBox.warning(self, "Warning", "Please select an entry to edit.")
            return
        
        entry = self.entries[selected]
        actual_pwd = self.table.item(selected, 2).data(Qt.ItemDataRole.UserRole)
        
        dialog = PasswordDialog(self, title=entry.get("title", ""), username=entry.get("username", ""), password=actual_pwd, notes=entry.get("notes", ""))
        if dialog.exec():
            data = dialog.get_data()
            if not data["title"]:
                QMessageBox.warning(self, "Warning", "Title cannot be empty!")
                return
            self.entries[selected] = data
            self.populate_table()

    def delete_entry(self):
        selected = self.table.currentRow()
        if selected < 0 or selected >= len(self.entries):
            QMessageBox.warning(self, "Warning", "Please select an entry to delete.")
            return
        
        confirm = QMessageBox.question(self, "Confirm Delete", "Are you sure you want to delete this entry?", QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No)
        if confirm == QMessageBox.StandardButton.Yes:
            del self.entries[selected]
            self.populate_table()

class AuthDialog(QDialog):
    def __init__(self, vault_file="vault.enc"):
        super().__init__()
        self.vault_file = vault_file
        self.master_key = None
        self.setWindowTitle("VaultLock Local - Authentication")
        self.setMinimumWidth(320)
        
        layout = QVBoxLayout(self)
        
        self.label = QLabel("Enter Master Password:")
        self.password_input = QLineEdit()
        self.password_input.setEchoMode(QLineEdit.EchoMode.Password)
        
        self.btn = QPushButton("Unlock / Create Vault")
        self.btn.clicked.connect(self.authenticate)
        
        layout.addWidget(self.label)
        layout.addWidget(self.password_input)
        layout.addWidget(self.btn)

    def authenticate(self):
        pwd = self.password_input.text()
        if not pwd:
            QMessageBox.warning(self, "Warning", "Password cannot be empty!")
            return
        
        if os.path.exists(self.vault_file) and os.path.getsize(self.vault_file) > 0:
            try:
                with open(self.vault_file, "rb") as f:
                    content = f.read()
                salt = content[:16]
                encrypted_data = content[16:]
                
                key = derive_key(pwd, salt)
                fernet = Fernet(key)
                fernet.decrypt(encrypted_data)
                self.master_key = key
                self.accept()
            except Exception:
                QMessageBox.critical(self, "Error", "Incorrect master password!")
        else:
            salt = os.urandom(16)
            key = derive_key(pwd, salt)
            fernet = Fernet(key)
            encrypted_data = fernet.encrypt(json.dumps([]).encode())
            with open(self.vault_file, "wb") as f:
                f.write(salt + encrypted_data)
            self.master_key = key
            self.accept()

def main():
    app = QApplication(sys.argv)
    
    auth = AuthDialog()
    if auth.exec() == QDialog.DialogCode.Accepted and auth.master_key:
        window = VaultWindow(auth.master_key)
        window.show()
        sys.exit(app.exec())

if __name__ == "__main__":
    main()
