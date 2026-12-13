from schemes import bfv, bgv, ckks

SCHEMES = {
    "bfv": bfv,
    "bgv": bgv,
    "ckks": ckks
}

def analyze(input_file, output_file, scheme):
    SCHEMES[scheme].analyze(input_file, output_file)
