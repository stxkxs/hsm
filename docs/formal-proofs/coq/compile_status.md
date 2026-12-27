# Compiling the model

All six files compile with Rocq 9.1.1. They import the standard library by its Rocq 9 name, `Stdlib`.

`uc_framework.v` comes first because every other file uses it, and `composition_theorem.v` comes last because it uses all of them:

```bash
cd docs/formal-proofs/coq
for file in uc_framework crypto_ideal_functionality keymgmt_ideal_functionality \
    auth_ideal_functionality audit_ideal_functionality composition_theorem; do
  rocq compile "$file.v"
done
```

`audit_ideal_functionality.v` gives one warning: `merkle_root` is declared as a recursive function but does not call itself.

The commands replace the output that is checked in here (`.vo`, `.vok`, `.vos`, `.glob` and `.aux` files), which comes from Rocq 9.1.0. Copy the `.v` files to another directory to leave it alone.

## Asking what a statement rests on

`Print Assumptions` lists everything that a statement takes for granted. Put this in a new file next to the compiled ones and compile it:

```coq
Require Import uc_framework auth_ideal_functionality.
Print Assumptions authentication_correctness.
Print Assumptions UniversalComposition.
```

The first command names one parameter, `ideal_verify_cert_signature`. The second names `UniversalComposition` itself, because it has no proof.
