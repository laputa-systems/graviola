# RSA generation: release gate

The parameterized producer is experimental. Do not use it in a product until an
independent cryptographic review and the checks below close this gate. This
branch preserves Graviola's warning that key generation is not side-channel
safe. Functional tests do not establish side-channel safety.

The current implementation branches on candidate primality, Miller–Rabin
intermediates, prime ordering, and invertibility. It computes the private
exponent using `invert_vartime`, and derives primality parameters with a
variable-time shift. Candidate and private-integer values are secret. Their
handling, including temporary storage, cleanup on entropy failure, compiled
arithmetic and memory access, needs review. The search iteration count is
inherently variable; the reviewer must define which observations are permitted
and whether they expose information about accepted primes. A remote timing
exploit has not been demonstrated here.

For unequal factor widths, private operations select the bounded reduction path
using both factor word widths. They use Montgomery reduction only when the
other factor fits the modulus radix; each caller establishes its input is less
than the product of the factors. Import validation and both private operation
paths normalize the input to the public modulus width. The path and its work
are fixed for a given key, but the factor word widths can reveal information
about an imported key. Review that observation for signing and decryption
before releasing the change.

Before product integration:

1. Specify the attacker model and permitted observations, including co-resident
   and physical observation. Obtain independent review of the entire generation
   path and its arithmetic dependencies. Replace or harden any unacceptable
   secret-dependent behavior using reviewed cryptographic methods, not a new
   prime algorithm invented for this consumer.
2. Check compiled code and conduct targeted constant-time and timing analysis
   on native supported architectures, including accepted-prime computation,
   inversion, candidate rejection and failures. Record methods and limits;
   passing statistical tests alone is not proof.
3. Validate key components and interoperability against independent known
   vectors and implementations; test parameter boundaries, entropy failures,
   retry behavior, serialization and private operations. Recheck zeroization
   across all exits. Qualify the actual Node build and compare its public API.
4. Measure build and runtime cost under the consumer's performance gates and
   document any policy differences before release.

The legacy generator supports 2048 through 8192 modulus bits and odd `u32` exponents
from 3. The 2048-bit floor is the consumer's explicit decision. Stock Node can
request larger moduli; the existing 8192-bit representation ceiling is an open
provider gap, not a decision to retire those requests. Imported-key support is
separate from the new generation floor.

Pinned Node 26.14 accepts a request for 8193 bits; one observed output has an
8192-bit modulus. A request for 8256 bits produced an 8256-bit modulus. This
legacy generator rejects both requests. Stock also accepts odd
exponents 3, 65539, and 4294967295. The producer accepts the entire odd `u32`
range from 3, subject to the size limit above.

The experimental wide public-key path stores limbs and scratch in buffers sized
from the public modulus. Length arithmetic is checked and allocations are
fallible. The decoder's outer width bound is the signed-int generation argument
of the pinned Node reference, not a claim that every size can be processed.
Large keys can require substantial memory and quadratic arithmetic work; an
operating system may overcommit memory despite a successful reservation. The
8256-bit public-key path has interoperability tests, while wider sizes and
resource behavior require further qualification. The legacy `SigningKey`
retains the 8192-bit ceiling and the release gate above remains open.

The separate `experimental-wide-rsa` feature exposes the experimental
`WideSigningKey` prototype, which generates and imports
request-sized private keys without changing the legacy `SigningKey` interface.
Its fallible public-key projection and blinded PKCS#1 SHA-256 signing are
implemented; RSA-PSS signing and private decryption are not. One generated
8256-bit key was imported and used by stock Node, and a stock key passed the
64-round import check and signed with the prototype. The prototype remains
unqualified for production. Its allocation behavior follows the public-width
limits above, and variable-time generation, validation, and operation paths
still require independent cryptographic and side-channel assurance.
Callers must impose their own resource limits on untrusted key widths before
using this feature; the producer has no practical operational cap yet.
