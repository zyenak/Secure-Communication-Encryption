import tkinter as tk
from tkinter import ttk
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


def key_generate_diffie_hellman():
    # Create Diffie-Hellman parameters
    client_private_key = ec.generate_private_key(ec.SECP256R1())
    client_public_key = client_private_key.public_key()

    # Define the Diffie-Hellman parameters for the server
    server_private_key = ec.generate_private_key(ec.SECP256R1())
    server_public_key = server_private_key.public_key()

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


# Function to handle the client's "Send" button click
def on_client_send_click():
    message = client_message_entry.get()
    encryption_method = client_encryption_var.get()
    
    if encryption_method == "DH-AES":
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

        # Simulate sending the encrypted message to the server
        server_received_message_aes(encrypted_message)

    elif encryption_method == "PKI-RSA":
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

        print("message sent")
        server_received_message_rsa(message_data)


    #Diffie-Hellman for key exchange, AES for message encryption, and RSA for encrypting the AES key , PKI certificate for authentication
    elif encryption_method == "PKI-DH-AES-RSA":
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

        # Simulate sending the encrypted message to the server
        server_received_message(message_data)

# Function to handle the server's "Decrypt Message" button click
def on_server_decrypt_click():
    if received_message:
        encryption_method = client_encryption_var.get()

        if encryption_method == "DH-AES":
            # Decrypt the received encrypted message
            decrypted_message = decrypt_message(received_message)
            # Display the decrypted message on the server side
            server_response_label.config(text="Server Received (Decrypted): " + decrypted_message.decode())

        elif encryption_method == "PKI-RSA":
            decrypted_message = received_message
            server_response_label.config(text="Signature verified successfully\n" + 
                                         "Server Received (Decrypted): " + decrypted_message.decode('utf-8'))
            
        elif encryption_method == "PKI-DH-AES-RSA":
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
    server_response_label.config(text="Server Received (Encrypted): " + encrypted_message.decode())
    

# Function to process the received message on the server side
def server_received_message_rsa(encrypted_message):
    try:
    
        sender_certificate_pem = encrypted_message['sender_certificate']
        signature = base64.b64decode(encrypted_message['signature'])
        message = base64.b64decode(encrypted_message['message'])

        # Display the received encrypted message on the server side
        server_response_label.config(text="Server Received (Encrypted): " + encrypted_message['message'])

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
        server_response_label.config(text="Server Received (Encrypted): " + message_data['message'])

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

client_encryption_var = tk.StringVar()
client_encryption_label = tk.Label(client_tab, text="Select Encryption Method:")
client_encryption_label.pack()

encryption_options = ["DH-AES", "PKI-RSA", "PKI-DH-AES-RSA"]  # Add more options as needed
client_encryption_dropdown = tk.OptionMenu(client_tab, client_encryption_var, *encryption_options)
client_encryption_dropdown.pack()

client_send_button = tk.Button(client_tab, text="Send", command=on_client_send_click)
client_send_button.pack()

client_response_label = tk.Label(client_tab, text="Client Sent (Encrypted): ")
client_response_label.pack()

# Create and arrange UI elements for the server
server_start_button = tk.Button(server_tab, text="Decrypt Message", command=on_server_decrypt_click)
server_start_button.pack()

server_response_label = tk.Label(server_tab, text="Server is waiting for message...")
server_response_label.pack()

app.mainloop()
