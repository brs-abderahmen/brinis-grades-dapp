"""Creates the RSA key pair of every actor (run once before starting the nodes).
keys/<actor>/private.pem stays with the node of that actor; pki/<actor>.pem is the shared public-key directory.
Author: Abderahmen Brinis"""
from config import ACTORS
from crypto_utils import generate_keypair

if __name__ == "__main__":
    for actor, info in ACTORS.items():
        created = generate_keypair(actor)
        print(f"{actor:<11} {info['role']:<10} {'key pair created' if created else 'already has a key pair'}")
