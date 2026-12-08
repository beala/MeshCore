// nRF52 builds with Bluetooth: keeps 7 KB of unused elliptic-curve tables out of the image.
//
// Bluetooth Secure Connections pairing (Bluefruit's BLESecurity, through Adafruit_nRFCrypto) uses the
// CryptoCell's P-256 (secp256r1) only. The CryptoCell library finds a curve through a table of getters
// (ssi_ecpki_info.c), and that table names all 11 curves it knows, so the linker brings in every curve's
// parameters, secp160k1 to secp521r1. Defining the ten that nothing asks for here, returning no domain,
// means the library's own getters (and their tables) are never linked. Asking for one of these curves now
// gets "no domain" instead of its parameters; nothing in MeshCore or the libraries it uses does.

#if defined(NRF52_PLATFORM)

extern "C" {
const void* SaSi_ECPKI_GetSecp160k1DomainP(void) { return 0; }
const void* SaSi_ECPKI_GetSecp160r1DomainP(void) { return 0; }
const void* SaSi_ECPKI_GetSecp160r2DomainP(void) { return 0; }
const void* SaSi_ECPKI_GetSecp192k1DomainP(void) { return 0; }
const void* SaSi_ECPKI_GetSecp192r1DomainP(void) { return 0; }
const void* SaSi_ECPKI_GetSecp224k1DomainP(void) { return 0; }
const void* SaSi_ECPKI_GetSecp224r1DomainP(void) { return 0; }
const void* SaSi_ECPKI_GetSecp256k1DomainP(void) { return 0; }
const void* SaSi_ECPKI_GetSecp384r1DomainP(void) { return 0; }
const void* SaSi_ECPKI_GetSecp521r1DomainP(void) { return 0; }
}

#endif
