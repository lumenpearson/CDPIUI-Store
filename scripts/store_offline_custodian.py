"""Generate and use one offline Ed25519 key for Store TUF signing."""

import argparse
from getpass import GetPassWarning, getpass
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import warnings

from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from securesystemslib.signer import CryptoSigner
from tuf.api.metadata import Metadata
from tuf.api.serialization import SerializationError


ROLES = ("root", "targets", "snapshot", "timestamp")
ENCRYPTED_PEM_HEADER = b"-----BEGIN ENCRYPTED PRIVATE KEY-----"


def custody_path(path: Path) -> Path:
    resolved_parent = path.parent.resolve(strict=True)
    for parent in (*path.absolute().parents, resolved_parent, *resolved_parent.parents):
        if os.path.lexists(parent / ".git"):
            raise ValueError("private key path must be outside Git checkouts")
    resolved_path = resolved_parent / path.name
    if resolved_path.is_symlink():
        raise ValueError("private key path must not be a symbolic link")
    return resolved_path


def require_new(path: Path) -> None:
    if os.path.lexists(path):
        raise FileExistsError(f"output already exists: {path}")


def prompt_passphrase(prompt: str) -> bytes:
    with warnings.catch_warnings():
        warnings.simplefilter("error", GetPassWarning)
        try:
            return getpass(prompt).encode("utf-8")
        except (EOFError, GetPassWarning) as error:
            raise ValueError("a terminal with hidden input is required") from error


def open_private_windows(path: Path) -> int:
    """Create with a protected owner-only DACL, without inheriting parent access."""
    import ctypes as c
    from ctypes import wintypes as w
    import msvcrt

    class SecurityAttributes(c.Structure):
        _fields_ = [("length", w.DWORD), ("descriptor", w.LPVOID), ("inherit_handle", w.BOOL)]

    advapi = c.WinDLL("advapi32", use_last_error=True)
    kernel = c.WinDLL("kernel32", use_last_error=True)
    convert = advapi.ConvertStringSecurityDescriptorToSecurityDescriptorW
    convert.argtypes = [w.LPCWSTR, w.DWORD, c.POINTER(w.LPVOID), c.POINTER(w.DWORD)]
    convert.restype = w.BOOL
    kernel.LocalFree.argtypes = [w.HLOCAL]
    kernel.LocalFree.restype = w.HLOCAL
    kernel.CloseHandle.argtypes = [w.HANDLE]
    kernel.CloseHandle.restype = w.BOOL
    create = kernel.CreateFileW
    create.argtypes = [w.LPCWSTR, w.DWORD, w.DWORD, c.POINTER(SecurityAttributes), w.DWORD, w.DWORD, w.HANDLE]
    create.restype = w.HANDLE

    descriptor = w.LPVOID()
    if not convert("D:P(A;;GA;;;OW)", 1, c.byref(descriptor), None):
        raise c.WinError(c.get_last_error())
    try:
        attributes = SecurityAttributes(c.sizeof(SecurityAttributes), descriptor, False)
        # GENERIC_WRITE, no sharing, CREATE_NEW, FILE_ATTRIBUTE_NORMAL.
        handle = create(str(path), 0x40000000, 0, c.byref(attributes), 1, 0x80, None)
        if handle == w.HANDLE(-1).value:
            raise c.WinError(c.get_last_error())
    finally:
        kernel.LocalFree(descriptor)
    try:
        return msvcrt.open_osfhandle(handle, os.O_WRONLY | os.O_BINARY)
    except OSError:
        kernel.CloseHandle(handle)
        path.unlink()
        raise


def write_new(path: Path, data: bytes, *, private: bool = False) -> None:
    if private and os.name == "nt":
        fd = open_private_windows(path)
    else:
        mode = 0o600 if private else 0o666
        fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY | getattr(os, "O_BINARY", 0), mode)
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(data)
    except OSError:
        path.unlink()
        raise


def json_bytes(record: dict) -> bytes:
    return (json.dumps(record, sort_keys=True, indent=2) + "\n").encode("utf-8")


def unique_fields(pairs: list[tuple[str, object]]) -> dict[str, object]:
    fields = dict(pairs)
    if len(fields) != len(pairs):
        raise ValueError("metadata contains duplicate JSON fields")
    return fields


def generate_key(private_path: Path, public_path: Path) -> None:
    private_path = custody_path(private_path)
    if private_path == public_path.resolve():
        raise ValueError("private and public output paths must be different")
    require_new(private_path)
    require_new(public_path)
    passphrase = prompt_passphrase("New key passphrase: ")
    confirmation = prompt_passphrase("Repeat key passphrase: ")
    if not passphrase or not hmac.compare_digest(passphrase, confirmation):
        raise ValueError("a matching, nonempty passphrase is required")

    private_key = Ed25519PrivateKey.generate()
    signer = CryptoSigner(private_key)
    public = signer.public_key
    protected = private_key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
        serialization.BestAvailableEncryption(passphrase),
    )
    write_new(private_path, protected, private=True)
    try:
        write_new(public_path, json_bytes({"keyid": public.keyid, **public.to_dict()}))
    except OSError:
        private_path.unlink()
        raise


def read_signing_metadata(path: Path, role: str, expected_digest: str, *, version: int = 1) -> Metadata:
    if type(version) is not int or version < 1:
        raise ValueError("requested metadata version must be a positive integer")
    if role == "root" and version != 1:
        raise ValueError("root signing requires version 1")
    if not re.fullmatch(r"[0-9a-fA-F]{64}", expected_digest):
        raise ValueError("expected a 64-digit SHA-256 digest")
    raw = path.read_bytes()
    if not hmac.compare_digest(hashlib.sha256(raw).hexdigest(), expected_digest.lower()):
        raise ValueError("metadata file SHA-256 differs from the expected digest")
    try:
        metadata = Metadata.from_dict(json.loads(raw.decode("utf-8"), object_pairs_hook=unique_fields))
    except (AttributeError, KeyError, TypeError, ValueError) as error:
        raise ValueError("expected an unambiguous UTF-8 TUF metadata envelope") from error
    if metadata.signed.type != role:
        raise ValueError("metadata does not match the requested TUF role")
    if type(metadata.signed.version) is not int or metadata.signed.version != version:
        raise ValueError(f"metadata does not match the requested version {version}")
    if "cdpiuiTestOnly" in metadata.signed.unrecognized_fields:
        raise ValueError("test-only metadata is ineligible for offline ceremony signatures")
    return metadata


def sign_metadata(
    metadata_path: Path, private_path: Path, signature_path: Path, role: str, digest: str, *, version: int = 1,
) -> None:
    metadata = read_signing_metadata(metadata_path, role, digest, version=version)
    try:
        payload = metadata.signed_bytes
    except SerializationError as error:
        raise ValueError("TUF payload cannot be canonically serialized") from error
    private_path = custody_path(private_path)
    require_new(signature_path)
    if not private_path.is_file():
        raise ValueError("expected a local encrypted Ed25519 key file")
    protected = private_path.read_bytes()
    if not protected.startswith(ENCRYPTED_PEM_HEADER):
        raise ValueError("expected an encrypted PKCS8 PEM key")
    password = prompt_passphrase("Key passphrase: ")
    try:
        private_key = serialization.load_pem_private_key(protected, password=password)
    except (TypeError, UnsupportedAlgorithm, ValueError) as error:
        raise ValueError("could not decrypt the private key") from error
    if not isinstance(private_key, Ed25519PrivateKey):
        raise ValueError("expected an Ed25519 private key")
    signer = CryptoSigner(private_key)
    if role == "root" and signer.public_key.keyid not in metadata.signed.roles["root"].keyids:
        raise ValueError("private key is not enrolled for this initial root")
    signature = signer.sign(payload)
    write_new(signature_path, json_bytes(signature.to_dict()))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    keygen = commands.add_parser("keygen", help="create a private key and its public TUF key record")
    keygen.add_argument("private_encrypted_pem", type=Path)
    keygen.add_argument("public_key_json", type=Path)
    sign = commands.add_parser("sign", help="sign verified TUF metadata")
    sign.add_argument("metadata_json", type=Path)
    sign.add_argument("private_encrypted_pem", type=Path)
    sign.add_argument("signature_json", type=Path)
    sign.add_argument("--role", required=True, choices=ROLES)
    sign.add_argument("--sha256", required=True)
    sign.add_argument("--version", type=int, default=1, help="expected metadata version (default 1, root limited to 1)")
    args = parser.parse_args(argv)
    try:
        if args.command == "keygen":
            generate_key(args.private_encrypted_pem, args.public_key_json)
        else:
            sign_metadata(
                args.metadata_json, args.private_encrypted_pem, args.signature_json,
                args.role, args.sha256, version=args.version,
            )
    except (OSError, ValueError) as error:
        parser.exit(1, f"Offline custodian failed: {error}\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
