import json
import socket
import tkinter as tk
from tkinter import ttk
from tkinter import messagebox
import base64
import datetime
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives import serialization
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from cryptography.hazmat.primitives.serialization import load_pem_private_key, load_pem_public_key
from cryptography import x509
from cryptography.x509.oid import NameOID
from cryptography.hazmat.primitives import hashes

# Define global variables to store selected parameters
selected_cipher_suite = None
client_certificate = None
server_certificate = None
client_private_key = None
server_public_key = None

client_socket = None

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

 

def key_generate_diffie_hellman():
    # Create Diffie-Hellman parameters
    client_private_key = ec.generate_private_key(ec.SECP256R1())
    client_public_key = client_private_key.public_key()

    # Save client private key to a file
    with open("dh_client_private_key.pem", "wb") as f:
        f.write(client_private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption()
        ))

    # Save client public key to a file
    with open("dh_client_public_key.pem", "wb") as f:
        f.write(client_public_key.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo
        ))
    


# Derive a 32-byte AES key from the shared key
def derive_aes_key(shared_key):
    aes_key = shared_key[-32:]
    print(aes_key)
    return aes_key


#------------------------------------RSA and PKI functions---------------------------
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


def rsa_encrypt(message, public_key):
    ciphertext = public_key.encrypt(
        message,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None,
        ),
    )
    return ciphertext



# Function to send a message to the server
def send_message(message):
    if client_socket:
        client_socket.send(message.encode('utf-8'))
    else:
        messagebox.showerror("Error", "Not connected to the server!")


# Function to initiate the handshake protocol 1: Select Cipher Suite
def initiate_handshake_protocol1():
    global client_socket
    
    global selected_cipher_suite
    selected_cipher_suite = cipher_suite_var.get()

    client_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    client_socket.connect(('localhost', 12345))
    client_socket.settimeout(30.0)

    if selected_cipher_suite:
        print(selected_cipher_suite)

        # Send the selected cipher suite to the server
        send_message(selected_cipher_suite)
    else:
        messagebox.showerror("Error", "Please select a cipher suite!")

    # Handshaking protocol 1
    handshake1_label.config(text="Handshake Protocol: Cipher Suit sent")

    # Handshaking protocol 2
    generate_certificates_PKI()  

    handshake2_label.config(text="Handshake Protocol: Initial Authentication: Client Certificate sent")

    # Handshaking protocol 3
    key_generate_diffie_hellman()
    handshake3_label.config(text="Handshake Protocol: Keys exchanged")


 
# Function to handle the client's "Send" button click
def on_client_send_click():
    global client_socket
    message = client_message_entry.get()
    encryption_method = cipher_suite_var.get()
    
    if encryption_method == "DH-AES-SHA256":
        key_generate_diffie_hellman()
        # Load client private key from a file
        with open("dh_client_private_key.pem", "rb") as f:
            client_private_key = serialization.load_pem_private_key(f.read(), password=None)

        # Load server public key from a file
        with open("dh_server_public_key.pem", "rb") as f:
            server_public_key = serialization.load_pem_public_key(f.read())

        # Perform the ECDH key exchange to derive a shared key
        shared_key = client_private_key.exchange(ec.ECDH(), server_public_key)
        
        # Derive a 32-byte AES key from the shared key
        aes_key = derive_aes_key(shared_key)

        # Use the derived AES key to create an AES cipher
        cipher = Fernet(base64.urlsafe_b64encode(aes_key))

        # Encrypt the message
        encrypted_message = cipher.encrypt(message.encode())

        # Display the encrypted message on the client side
        client_response_label.config(text="Client Sent(Encrypted): " + encrypted_message.decode())

        print("message sending")
        client_socket.send(encrypted_message)

        print("message sent")

    elif encryption_method == "PKI-RSA-SHA256":
        generate_certificates_PKI()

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

        # Display the received encrypted message on the server side
        client_response_label.config(text="Client Sent (Encrypted): " + message_data["message"])

        print("message sending")

        client_socket.send(json.dumps(message_data).encode('utf-8'))

        print("message sent")


    #Diffie-Hellman for key exchange, AES for message encryption, and RSA for encrypting the AES key , PKI certificate for authentication
    elif encryption_method == "PKI-DH-AES-RSA-SHA256":
        generate_certificates_PKI() #also generates RSA key pairs
        key_generate_diffie_hellman()

        # Load client private key from a file
        with open("dh_client_private_key.pem", "rb") as f:
            client_private_key = serialization.load_pem_private_key(f.read(), password=None)

        # Load server public key from a file
        with open("dh_server_public_key.pem", "rb") as f:
            server_public_key = serialization.load_pem_public_key(f.read())

        # Perform the ECDH key exchange to derive a shared key
        shared_key = client_private_key.exchange(ec.ECDH(), server_public_key)

        # Derive a 32-byte AES key from the shared key
        aes_key = derive_aes_key(shared_key)

        # Use the derived AES key to create an AES cipher
        cipher = Fernet(base64.urlsafe_b64encode(aes_key))

        # Encrypt the message with AES
        encrypted_message = cipher.encrypt(message.encode())

        signature = sign_message_PKI(encrypted_message)

        # Encrypt the AES key with the server's public RSA key
        # Load the server's certificate
        with open("pki_server_certificate.pem", "rb") as f:
            server_certificate = x509.load_pem_x509_certificate(f.read())

        encrypted_aes_key = rsa_encrypt(aes_key, server_certificate.public_key())

        # Include the encrypted message and encrypted AES key in the message
        message_data = {
            'message': base64.b64encode(encrypted_message).decode('utf-8'),
            'encrypted_aes_key': base64.b64encode(encrypted_aes_key).decode('utf-8'),
            'sender_certificate': server_certificate.public_bytes(Encoding.PEM).decode('utf-8'),
            'signature': base64.b64encode(signature).decode('utf-8'),  # Include the signature
        }

        # Display the received encrypted message on the server side
        client_response_label.config(text="Client Sent (Encrypted): " + message_data["message"])

        print("message sending")
        client_socket.send(json.dumps(message_data).encode('utf-8'))

        print("message sent")
   




# Create the main application window
app = tk.Tk()
app.title("Client")

# Create and arrange UI elements
cipher_suite_label = tk.Label(app, text="Select Cipher Suite:")
cipher_suite_label.pack()

cipher_suite_var = tk.StringVar()
cipher_suite_var.set("Select a cipher suite")

cipher_suite_options = ["DH-AES-SHA256", "PKI-RSA-SHA256", "PKI-DH-AES-RSA-SHA256"]
cipher_suite_dropdown = tk.OptionMenu(app, cipher_suite_var, *cipher_suite_options)
cipher_suite_dropdown.pack()

initiate_handshake1_button = tk.Button(app, text="Initiate Handshake Protocol", command=initiate_handshake_protocol1)
initiate_handshake1_button.pack()

handshake1_label = tk.Label(app, text="")
handshake1_label.pack()

handshake2_label = tk.Label(app, text="")
handshake2_label.pack()

handshake3_label = tk.Label(app, text="")
handshake3_label.pack()

#for space
label0 = tk.Label(text="")
label0.pack()
label1 = tk.Label(text="")
label1.pack()

# Create and arrange UI elements for the client
client_message_label = tk.Label(text="Enter message:")
client_message_label.pack()

client_message_entry = tk.Entry()
client_message_entry.pack()


client_send_button = tk.Button(text="Send", command=on_client_send_click)
client_send_button.pack()

client_response_label = tk.Label(text="Client Sent (Encrypted): ")
client_response_label.pack()


app.mainloop()
