# What it means that the model compiles

All six files in `coq/` compile with Rocq 9.1.1. [coq/compile_status.md](coq/compile_status.md) has the commands.

This shows two things: the definitions are well-formed, and the two finished proofs are correct.

It does not show that the other statements are true. Rocq accepts an open statement (`Admitted`) and an assumption (`Axiom` or `Parameter`) without a proof, and the model has 18 of the first kind and 37 of the second. [VERIFICATION_STATUS.md](VERIFICATION_STATUS.md) lists them.
