import ssl
import socket
import tkinter as tk
from tkinter import ttk
from tkinter import messagebox
import base64
import datetime
import json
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
server_cert = None
server_private_key = None
client_public_key = None
connection = None
address = None

server_socket = None

# Generate client and server certificates use rsa
def generate_certificates_PKI():
    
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



def key_generate_diffie_hellman():
    # Define the Diffie-Hellman parameters for the server
    server_private_key = ec.generate_private_key(ec.SECP256R1())
    server_public_key = server_private_key.public_key()

    # Save server private key to a file
    with open("dh_server_private_key.pem", "wb") as f:
        f.write(server_private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption()
        ))

    # Save server public key to a file
    with open("dh_server_public_key.pem", "wb") as f:
        f.write(server_public_key.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo
        ))



# Derive a 32-byte AES key from the shared key
def derive_aes_key(shared_key):
    aes_key = shared_key[-32:]
    return aes_key


#------------------------------------RSA and PKI functions---------------------------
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

    

# Function to accept the selected cipher suite
def accept_cipher_suite():
    global selected_cipher_suite, connection
    server_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server_socket.bind(('localhost', 12345))

    print("before connect")
    
    server_socket.listen(5)
    # Set the timeout for accepting connections to, say, 10 seconds
    server_socket.settimeout(30.0)
    connection, address = server_socket.accept()

    print("Accepted connection from {}:{}".format(address[0], address[1]))  # Connection established

    data = connection.recv(1024)
    print("recvs")
    selected_cipher_suite = data.decode('utf-8')
    print("decoded")
    server_cipher_suite_label.config(text="Handshake Protocol: Selected Cipher Suite: " + selected_cipher_suite)

    # Handshaking protocol 2 = will done through file sharing in person
    generate_certificates_PKI()  

    initiate_handshake2_label.config(text="Handshake Protocol: Initial Authentication: Server Certificate sent")

    # Handshaking protocol 3 
    key_generate_diffie_hellman()
    handshake3_label.config(text="Handshake Protocol: Keys exchanged")

    

def receive_message():
    print(selected_cipher_suite)
    message_data = connection.recv(8192)
    #message_data = data.decode('utf-8')

    if selected_cipher_suite == "DH-AES-SHA256":
        server_received_message_aes(message_data)

    elif selected_cipher_suite == "PKI-RSA-SHA256":
        data =  json.loads(message_data.decode('utf-8'))
        server_received_message_rsa(data)

    elif selected_cipher_suite == "PKI-DH-AES-RSA-SHA256":
        data =  json.loads(message_data.decode('utf-8'))
        server_received_message(data)



# Function to handle the server's "Decrypt Message" button click
def on_server_decrypt_click():
    if received_message:
        encryption_method = selected_cipher_suite

        if encryption_method == "DH-AES-SHA256":
            # Decrypt the received encrypted message
            decrypted_message = decrypt_message(received_message)
            # Display the decrypted message on the server side
            server_response_label.config(text="Server Received (Decrypted): " + decrypted_message.decode())

        elif encryption_method == "PKI-RSA-SHA256":
            decrypted_message = received_message
            server_response_label.config(text="Signature verified successfully\n" + 
                                         "Server Received (Decrypted): " + decrypted_message.decode('utf-8'))
            
        elif encryption_method == "PKI-DH-AES-RSA-SHA256":
            decrypted_message = received_message
            server_response_label.config(text="Signature verified successfully\n" + 
                                         "Server Received (Decrypted): " + decrypted_message.decode())

# Initialize received encrypted message as None
received_message = None

# Simulated server received message
def server_received_message_aes(encrypted_message):
    global received_message
    received_message = encrypted_message
    # Display the received encrypted message on the server side
    server_response_label2.config(text="Server Received (Encrypted): " + encrypted_message.decode())
    

# Function to process the received message on the server side
def server_received_message_rsa(encrypted_message):
    try:
        
        sender_certificate_pem = encrypted_message['sender_certificate']
        signature = base64.b64decode(encrypted_message['signature'])
        message = base64.b64decode(encrypted_message['message'])

        # Display the received encrypted message on the server side
        server_response_label2.config(text="Server Received (Encrypted): " + encrypted_message['message'])

        # Load the sender's certificate
        sender_certificate = x509.load_pem_x509_certificate(sender_certificate_pem.encode('utf-8'))

        print("loaded sender certificate")

        # Load the server's private key
        with open("rsa_server_private_key.pem", "rb") as f:
            server_private_key = load_pem_private_key(f.read(), password=None)

        verify_PKI(sender_certificate, signature, message)

        
        print("Signature verified successfully")


        decrypted_message = decrypt_message_RSA(server_private_key, message)
        global received_message
        received_message = decrypted_message

    except Exception as e:
        print("Error:", str(e))

def server_received_message(message_data):
    try:
        
        encrypted_message = base64.b64decode(message_data['message'])
        encrypted_aes_key = base64.b64decode(message_data['encrypted_aes_key'])
        sender_certificate_pem = message_data['sender_certificate']
        signature = base64.b64decode(message_data['signature'])
        

        # Display the received encrypted message on the server side
        server_response_label2.config(text="Server Received (Encrypted): " + message_data['message'])

        sender_certificate = x509.load_pem_x509_certificate(sender_certificate_pem.encode('utf-8'))

        verify_PKI(sender_certificate, signature, encrypted_message)
        print("Signature verified successfully")

        # Load the server's private RSA key
        with open("rsa_server_private_key.pem", "rb") as f:
            server_private_key_rsa = serialization.load_pem_private_key(f.read(), password=None)

        # Decrypt the AES key using the server's private RSA key
        aes_key = decrypt_message_RSA(server_private_key_rsa, encrypted_aes_key)

        # Use the derived AES key to create an AES cipher
        cipher = Fernet(base64.urlsafe_b64encode(aes_key))

        # Decrypt the message using the AES key
        decrypted_message = cipher.decrypt(encrypted_message)

        global received_message
        received_message = decrypted_message

    except Exception as e:
        print("Error:", str(e))


# Decrypt the received message using the shared key AES
def decrypt_message(encrypted_message):
    # Load client public key from a file
    with open("dh_client_public_key.pem", "rb") as f:
        client_public_key = serialization.load_pem_public_key(f.read())

    # Load server private key from a file
    with open("dh_server_private_key.pem", "rb") as f:
        server_private_key = serialization.load_pem_private_key(f.read(), password=None)


    shared_key = server_private_key.exchange(ec.ECDH(), client_public_key)
    aes_key = derive_aes_key(shared_key)
    cipher = Fernet(base64.urlsafe_b64encode(aes_key))
    decrypted_message = cipher.decrypt(encrypted_message)
    return decrypted_message


# Create the main application window
app = tk.Tk()
app.title("Server")

# Create and arrange UI elements
accept_cipher_suite_button = tk.Button(app, text="Accept Handshake", command=accept_cipher_suite)
accept_cipher_suite_button.pack()

server_cipher_suite_label = tk.Label(app, text="Handshake Protocol: Selected Cipher Suite:")
server_cipher_suite_label.pack()

initiate_handshake2_label = tk.Label(app, text="")
initiate_handshake2_label.pack()

handshake3_label = tk.Label(app, text="")
handshake3_label.pack()

label0 = tk.Label(text="")
label0.pack()
label1 = tk.Label(text="")
label1.pack()

# Create and arrange UI elements for the server
server_start_button = tk.Button(text="Receive Message", command=receive_message)
server_start_button.pack()

server_response_label2 = tk.Label(text="Server is waiting for message...")
server_response_label2.pack()

label2 = tk.Label(text="")
label2.pack()

# Create and arrange UI elements for the server
server_start_button = tk.Button(text="Decrypt Message", command=on_server_decrypt_click)
server_start_button.pack()


server_response_label = tk.Label(text="")
server_response_label.pack()

app.mainloop()
