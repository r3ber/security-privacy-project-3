import json
from pathlib import Path
import openfhe as fhe


BATCH_SIZE = 256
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
    public = Path("public")
    private = Path("private")
    public.mkdir(exist_ok=True)
    private.mkdir(mode=0o700, exist_ok=True)
    if (private / "secret_key.bin").exists():
        raise FileExistsError("Use a new work directory for a new BGV key set")

    params = fhe.CCParamsBGVRNS()
    params.SetSecurityLevel(fhe.HEStd_128_classic)
    # This prime leaves 256 * 30**2 inside the centered decoding range.
    params.SetPlaintextModulus(PLAINTEXT_MODULUS)
    params.SetBatchSize(BATCH_SIZE)
    params.SetMultiplicativeDepth(1)
    # A 256-slot sum uses eight rotate-and-add steps after one square.
    params.SetEvalAddCount(8)
    params.SetKeySwitchCount(9)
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
        raise OSError("Could not serialize BGV multiplication keys")
    if not context.SerializeEvalAutomorphismKey(str(public / "sum_keys.bin"), fhe.BINARY, tag):
        raise OSError("Could not serialize BGV summation keys")
    _save(private / "secret_key.bin", keys.secretKey)


def encrypt(values, filename):
    if not 1 <= len(values) <= BATCH_SIZE:
        raise ValueError("Expected between 1 and 256 salaries")
    if any(type(value) is not int or not 10 <= value <= 30 for value in values):
        raise ValueError("Expected integer salaries between 10 and 30")
    context = _load(Path("public/context.bin"), fhe.DeserializeCryptoContext)
    public_key = _load(Path("public/public_key.bin"), fhe.DeserializePublicKey)
    plaintext = context.MakePackedPlaintext(values)
    _save(filename, context.Encrypt(public_key, plaintext))
    Path(f"{filename}.json").write_text(json.dumps({"n": len(values)}), encoding="utf-8")


def analyze(input_file, output_file):
    input_file = Path(input_file)
    output_file = Path(output_file)
    public = input_file.parent
    count = json.loads(Path(f"{input_file}.json").read_text(encoding="utf-8"))["n"]
    if type(count) is not int or not 1 <= count <= BATCH_SIZE:
        raise ValueError("Invalid public salary count")
    context = _load(public / "context.bin", fhe.DeserializeCryptoContext)
    if not context.DeserializeEvalMultKey(str(public / "mult_keys.bin"), fhe.BINARY):
        raise OSError("Could not load BGV multiplication keys")
    if not context.DeserializeEvalAutomorphismKey(str(public / "sum_keys.bin"), fhe.BINARY):
        raise OSError("Could not load BGV summation keys")
    salaries = _load(input_file, fhe.DeserializeCiphertext)

    # Square slot by slot before reduction. Unused packed slots encode zero.
    squares = context.EvalMult(salaries, salaries)
    # Round up to the next power of two for packed summation.
    slots = 1 << (count - 1).bit_length()
    manifest = {"n": count}
    for label, ciphertext in (("sum", salaries), ("sum_squares", squares)):
        result = output_file.with_name(f"{output_file.stem}.{label}.bin")
        _save(result, context.EvalSum(ciphertext, slots))
        manifest[label] = result.name
    output_file.write_text(json.dumps(manifest), encoding="utf-8")


def decrypt(filename):
    filename = Path(filename)
    manifest = json.loads(filename.read_text(encoding="utf-8"))
    context = _load(Path("public/context.bin"), fhe.DeserializeCryptoContext)
    secret_key = _load(Path("private/secret_key.bin"), fhe.DeserializePrivateKey)

    def decrypt_sum(label):
        ciphertext = _load(filename.parent / manifest[label], fhe.DeserializeCiphertext)
        return context.Decrypt(secret_key, ciphertext).GetPackedValue()[0]

    return manifest["n"], decrypt_sum("sum"), decrypt_sum("sum_squares")
