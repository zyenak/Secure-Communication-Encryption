import tkinter as tk
from tkinter import ttk
import datetime
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from cryptography.hazmat.primitives.serialization import load_pem_private_key, load_pem_public_key
from cryptography import x509
from cryptography.x509.oid import NameOID
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
import base64
import json

# Generate keys using rsa
# Generate client and server certificates
def generate_certificates_PKI():
    client_private_key = rsa.generate_private_key(
        public_exponent=65537,
        key_size=2048
    )

    client_private_pem = client_private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.TraditionalOpenSSL,
        encryption_algorithm=serialization.NoEncryption()
    )

    with open("rsa_client_private_key.pem", "wb") as f:
        f.write(client_private_pem)

    server_private_key = rsa.generate_private_key(
        public_exponent=65537,
        key_size=2048
    )

    server_private_pem = server_private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.TraditionalOpenSSL,
        encryption_algorithm=serialization.NoEncryption()
    )

    with open("rsa_server_private_key.pem", "wb") as f:
        f.write(server_private_pem)

    # Create a self-signed certificate for the client
    client_public_key = client_private_key.public_key()
    client_subject = x509.Name([
        x509.NameAttribute(NameOID.COUNTRY_NAME, "US"),
        x509.NameAttribute(NameOID.STATE_OR_PROVINCE_NAME, "California"),
        x509.NameAttribute(NameOID.LOCALITY_NAME, "San Francisco"),
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, "MyClient"),
        x509.NameAttribute(NameOID.COMMON_NAME, "MyClient Certificate"),
    ])

    client_issuer = client_subject
    client_cert = x509.CertificateBuilder().subject_name(
        client_subject
    ).issuer_name(
        client_issuer
    ).public_key(
        client_public_key
    ).serial_number(
        x509.random_serial_number()
    ).not_valid_before(
        datetime.datetime.utcnow()
    ).not_valid_after(
        datetime.datetime.utcnow() + datetime.timedelta(days=365)
    ).add_extension(
        x509.BasicConstraints(ca=False, path_length=None), critical=True
    ).sign(client_private_key, hashes.SHA256())

    # Save the client certificate to a file
    with open("pki_client_certificate.pem", "wb") as f:
        f.write(client_cert.public_bytes(serialization.Encoding.PEM))

    # Create a self-signed certificate for the server
    server_public_key = server_private_key.public_key()
    server_subject = x509.Name([
        x509.NameAttribute(NameOID.COUNTRY_NAME, "US"),
        x509.NameAttribute(NameOID.STATE_OR_PROVINCE_NAME, "California"),
        x509.NameAttribute(NameOID.LOCALITY_NAME, "San Francisco"),
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, "MyServer"),
        x509.NameAttribute(NameOID.COMMON_NAME, "MyServer Certificate"),
    ])

    server_issuer = server_subject
    server_cert = x509.CertificateBuilder().subject_name(
        server_subject
    ).issuer_name(
        server_issuer
    ).public_key(
        server_public_key
    ).serial_number(
        x509.random_serial_number()
    ).not_valid_before(
        datetime.datetime.utcnow()
    ).not_valid_after(
        datetime.datetime.utcnow() + datetime.timedelta(days=365)
    ).add_extension(
        x509.BasicConstraints(ca=False, path_length=None), critical=True
    ).sign(server_private_key, hashes.SHA256())

    # Save the server certificate to a file
    with open("pki_server_certificate.pem", "wb") as f:
        f.write(server_cert.public_bytes(serialization.Encoding.PEM))

generate_certificates_PKI()

def sign_message_PKI(encrypted_message):

    # Load the client's private key
    with open("rsa_client_private_key.pem", "rb") as f:
        client_private_key = load_pem_private_key(f.read(), password=None)

    
    # Sign the encrypted message with the client's private key using OAEP padding
    signature = client_private_key.sign(
        encrypted_message,
        padding.PKCS1v15(),
        hashes.SHA256()
    )

    return(signature)

def encrypt_message_RSA(server_certificate, message):
    # Encrypt the message with the server's public key using OAEP padding
    #digest (hash on message) is encrypted
    encrypted_message = server_certificate.public_key().encrypt(
        message.encode('utf-8'),
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None
        )
    )
    return encrypted_message




# Function to handle the client's "Send" button click
def on_client_send_click():
    message = client_message_entry.get()

    
    # Load the server's certificate
    with open("pki_server_certificate.pem", "rb") as f:
        server_certificate = x509.load_pem_x509_certificate(f.read())

    
    encrypted_message = encrypt_message_RSA(server_certificate, message)

    signature = sign_message_PKI(encrypted_message)

    # Serialize the client certificate, encrypted message, and signature for sending
    message_data = {
        'message': base64.b64encode(encrypted_message).decode('utf-8'),
        'sender_certificate': server_certificate.public_bytes(Encoding.PEM).decode('utf-8'),
        'signature': base64.b64encode(signature).decode('utf-8'),  # Include the signature
    }

    print("message sent")
    server_received_message(message_data)

def verify_PKI(sender_certificate, signature, message):
    
    sender_public_key = sender_certificate.public_key()
    try:
        sender_public_key.verify(
            signature,
            message,
            padding.PKCS1v15(),
            hashes.SHA256()
        )
    except Exception as e:
        print(e)
    return


def decrypt_message_RSA(server_private_key, message):# Decrypt the message using the server's private key
    decrypted_message = server_private_key.decrypt(
        message,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None
        )
    )
    return decrypted_message

# Function to process the received message on the server side
def server_received_message(encrypted_message):
    try:
        print("message recvs")
        sender_certificate_pem = encrypted_message['sender_certificate']
        signature = base64.b64decode(encrypted_message['signature'])
        message = base64.b64decode(encrypted_message['message'])

        print("message decoded")

        # Load the sender's certificate
        sender_certificate = x509.load_pem_x509_certificate(sender_certificate_pem.encode('utf-8'))

        print("loaded sender certificate")

        # Load the server's private key
        with open("rsa_server_private_key.pem", "rb") as f:
            server_private_key = load_pem_private_key(f.read(), password=None)

        verify_PKI(sender_certificate, signature, message)

        print("Signature verified successfully")

        decrypted_message = decrypt_message_RSA(server_private_key, message)

        server_response_label.config(text="Server Received and Verified (Decrypted): " + decrypted_message.decode('utf-8'))
    except Exception as e:
        print("Error:", str(e))

# Create the main application window
app = tk.Tk()
app.title("Secure Client-Server Communication")

# Create a notebook for the tabbed interface
notebook = ttk.Notebook(app)

# Create tabs for the client and server
client_tab = ttk.Frame(notebook)
server_tab = ttk.Frame(notebook)

notebook.add(client_tab, text="Client")
notebook.add(server_tab, text="Server")

notebook.pack(expand=1, fill="both")

# Create and arrange UI elements for the client
client_message_label = tk.Label(client_tab, text="Enter message:")
client_message_label.pack()

client_message_entry = tk.Entry(client_tab)
client_message_entry.pack()

client_send_button = tk.Button(client_tab, text="Send", command=on_client_send_click)
client_send_button.pack()

client_response_label = tk.Label(client_tab, text="Client Received:")
client_response_label.pack()

# Create and arrange UI elements for the server
server_decrypt_button = tk.Button(server_tab, text="Verify and Decrypt", command=server_received_message)
server_decrypt_button.pack()

server_response_label = tk.Label(server_tab, text="Server Received:")
server_response_label.pack()

app.mainloop()