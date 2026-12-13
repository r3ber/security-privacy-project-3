import json
from pathlib import Path

import openfhe as fhe


BATCH_SIZE = 256
MAX_SALARY = 30
MIN_SALARY = 10
PLAINTEXT_MODULUS = 786433


def _save(path, value):
    if not fhe.SerializeToFile(str(path), value, fhe.BINARY):
        raise OSError(f"Could not serialize {path}")


def _load(path, deserialize):
    value, success = deserialize(str(path), fhe.BINARY)
    if not success:
        raise OSError(f"Could not deserialize {path}")
    return value


def keygen():
    """Create the BFV context and keys in the holder's working directory."""
    public = Path("public")
    private = Path("private")
    public.mkdir(exist_ok=True)
    private.mkdir(mode=0o700, exist_ok=True)
    if (private / "secret_key.bin").exists():
        raise FileExistsError("Use a new work directory for a new BFV key set")

    params = fhe.CCParamsBFVRNS()
    params.SetSecurityLevel(fhe.HEStd_128_classic)
    params.SetBatchSize(BATCH_SIZE)
    params.SetMultiplicativeDepth(1)
    # The largest sum of squares is 256 * 30**2, below half the modulus.
    params.SetPlaintextModulus(PLAINTEXT_MODULUS)
    context = fhe.GenCryptoContext(params)
    if (PLAINTEXT_MODULUS - 1) % (2 * context.GetRingDimension()) != 0:
        raise ValueError("Plaintext modulus does not support packing at this ring dimension")
    for feature in (fhe.PKE, fhe.KEYSWITCH, fhe.LEVELEDSHE, fhe.ADVANCEDSHE):
        context.Enable(feature)

    keys = context.KeyGen()
    context.EvalMultKeyGen(keys.secretKey)
    context.EvalSumKeyGen(keys.secretKey)
    tag = keys.publicKey.GetKeyTag()
    _save(public / "context.bin", context)
    _save(public / "public_key.bin", keys.publicKey)
    if not context.SerializeEvalMultKey(str(public / "mult_keys.bin"), fhe.BINARY, tag):
        raise OSError("Could not serialize BFV multiplication keys")
    if not context.SerializeEvalAutomorphismKey(
        str(public / "sum_keys.bin"), fhe.BINARY, tag
    ):
        raise OSError("Could not serialize BFV summation keys")
    _save(private / "secret_key.bin", keys.secretKey)


def encrypt(values, filename):
    """Pack and encrypt the salaries, writing their count as public metadata."""
    count = len(values)
    if not 1 <= count <= BATCH_SIZE:
        raise ValueError(f"Expected between 1 and {BATCH_SIZE} salaries")
    if any(
        type(value) is not int or not MIN_SALARY <= value <= MAX_SALARY
        for value in values
    ):
        raise ValueError(f"Expected integer salaries between {MIN_SALARY} and {MAX_SALARY}")

    public = Path("public")
    context = _load(public / "context.bin", fhe.DeserializeCryptoContext)
    public_key = _load(public / "public_key.bin", fhe.DeserializePublicKey)
    plaintext = context.MakePackedPlaintext(values)
    _save(filename, context.Encrypt(public_key, plaintext))
    Path(f"{filename}.json").write_text(json.dumps({"n": count}), encoding="utf-8")


def analyze(input_file, output_file):
    """Sum the salaries and their squares using the evaluation keys next to the input."""
    input_file = Path(input_file)
    output_file = Path(output_file)
    public = input_file.parent
    count = json.loads(Path(f"{input_file}.json").read_text(encoding="utf-8"))["n"]
    if type(count) is not int or not 1 <= count <= BATCH_SIZE:
        raise ValueError("Invalid public salary count")

    context = _load(public / "context.bin", fhe.DeserializeCryptoContext)
    if not context.DeserializeEvalMultKey(str(public / "mult_keys.bin"), fhe.BINARY):
        raise OSError("Could not load BFV multiplication keys")
    if not context.DeserializeEvalAutomorphismKey(str(public / "sum_keys.bin"), fhe.BINARY):
        raise OSError("Could not load BFV summation keys")

    salaries = _load(input_file, fhe.DeserializeCiphertext)
    squares = context.EvalMult(salaries, salaries)

    # Round up to a power of two. Unused slots contain zeros.
    slots = 1 << (count - 1).bit_length()
    manifest = {"n": count}
    for label, ciphertext in (("sum", salaries), ("sum_squares", squares)):
        if slots > 1:
            ciphertext = context.EvalSum(ciphertext, slots)
        result = output_file.with_name(f"{output_file.stem}.{label}.bin")
        _save(result, ciphertext)
        manifest[label] = result.name
    output_file.write_text(json.dumps(manifest), encoding="utf-8")


def decrypt(filename):
    """Return the salary count, exact sum, and exact sum of squares."""
    filename = Path(filename)
    manifest = json.loads(filename.read_text(encoding="utf-8"))
    context = _load(Path("public/context.bin"), fhe.DeserializeCryptoContext)
    secret_key = _load(Path("private/secret_key.bin"), fhe.DeserializePrivateKey)

    def decrypt_sum(label):
        ciphertext = _load(filename.parent / manifest[label], fhe.DeserializeCiphertext)
        plaintext = context.Decrypt(secret_key, ciphertext)
        return plaintext.GetPackedValue()[0]

    return manifest["n"], decrypt_sum("sum"), decrypt_sum("sum_squares")
