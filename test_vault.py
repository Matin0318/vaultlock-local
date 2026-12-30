import os
import pytest
from vaultlock_core import derive_key
from cryptography.fernet import Fernet
import json

def test_key_derivation():
    salt = os.urandom(16)
    key1 = derive_key("mypassword", salt)
    key2 = derive_key("mypassword", salt)
    key3 = derive_key("otherpassword", salt)
    
    assert key1 == key2
    assert key1 != key3

def test_vault_logic(tmp_path):
    vault_path = str(tmp_path / "test_vault.enc")
    salt = os.urandom(16)
    key = derive_key("testmaster", salt)
    
    entries = [{"title": "GitHub", "username": "user1", "password": "secretpassword", "notes": "work"}]
    fernet = Fernet(key)
    encrypted_data = fernet.encrypt(json.dumps(entries).encode())
    
    with open(vault_path, "wb") as f:
        f.write(salt + encrypted_data)
        
    with open(vault_path, "rb") as f:
        content = f.read()
    
    r_salt = content[:16]
    r_encrypted = content[16:]
    r_key = derive_key("testmaster", r_salt)
    r_fernet = Fernet(r_key)
    r_decrypted = json.loads(r_fernet.decrypt(r_encrypted).decode())
    
    assert len(r_decrypted) == 1
    assert r_decrypted[0]["title"] == "GitHub"
    assert r_decrypted[0]["password"] == "secretpassword"
