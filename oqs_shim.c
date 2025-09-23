#include <stdlib.h>
#include <string.h>
#include "oqs/oqs.h"
#ifdef __EMSCRIPTEN__
#include <emscripten/emscripten.h>
#define EXPORT EMSCRIPTEN_KEEPALIVE
#else
#define EXPORT
#endif

static OQS_SIG *sig = NULL;
static OQS_KEM *kem = NULL;

static uint8_t *dili_pk = NULL, *dili_sk = NULL, *dili_sig = NULL;
static size_t dili_pk_len=0, dili_sk_len=0, dili_sig_len=0;

static uint8_t *kyber_pk = NULL, *kyber_sk = NULL, *kyber_ct = NULL, *kyber_k = NULL;
static size_t kyber_pk_len=0, kyber_sk_len=0, kyber_ct_len=0, kyber_k_len=0;

static const char *KEM_NAME = "ML-KEM-512";
static const char *SIG_NAME = "ML-DSA-44";

const char *kem_selected_name(void) {
  return KEM_NAME;
}

const char *dili_selected_name(void) { return SIG_NAME; }

static void ensure_sig() {
  if (!sig) sig = OQS_SIG_new(SIG_NAME);
}

static void ensure_kem() {
  if (!kem) { kem = OQS_KEM_new(KEM_NAME); }
}

static void alloc_replace(uint8_t **p, size_t *plen, size_t n) {
  if (*p) free(*p);
  *p = (uint8_t*)malloc(n);
  *plen = n;
}

EXPORT int dili_keypair(void) {
  ensure_sig();
  if (!sig) return 1;
  alloc_replace(&dili_pk, &dili_pk_len, sig->length_public_key);
  alloc_replace(&dili_sk, &dili_sk_len, sig->length_secret_key);
  return OQS_SIG_keypair(sig, dili_pk, dili_sk);
}

EXPORT int dili_sign(uint8_t *sk, size_t sk_len, uint8_t *msg, size_t msg_len) {
  ensure_sig();
  if (!sig || sk_len != sig->length_secret_key) return 2;
  // max sig length is sig->length_signature
  alloc_replace(&dili_sig, &dili_sig_len, sig->length_signature);
  size_t actual = 0;
  int rc = OQS_SIG_sign(sig, dili_sig, &actual, msg, msg_len, sk);
  if (rc != OQS_SUCCESS) return 3;
  if (actual < dili_sig_len) {
    uint8_t *tmp = (uint8_t*)realloc(dili_sig, actual);
    if (tmp) { dili_sig = tmp; dili_sig_len = actual; }
    else { dili_sig_len = actual; } // keep old ptr, use shorter len
  }
  return 0;
}

EXPORT int dili_verify(uint8_t *pk, size_t pk_len, uint8_t *msg, size_t msg_len, uint8_t *sigbuf, size_t siglen) {
  ensure_sig();
  if (!sig || pk_len != sig->length_public_key) return 2;
  return OQS_SIG_verify(sig, msg, msg_len, sigbuf, siglen, pk);
}

EXPORT int kyber_keypair(void) {
  ensure_kem();
  if (!kem) return 1;
  alloc_replace(&kyber_pk, &kyber_pk_len, kem->length_public_key);
  alloc_replace(&kyber_sk, &kyber_sk_len, kem->length_secret_key);
  return OQS_KEM_keypair(kem, kyber_pk, kyber_sk);
}

EXPORT int kyber_encaps(uint8_t *pk, size_t pk_len) {
  ensure_kem();
  if (!kem || pk_len != kem->length_public_key) return 2;
  alloc_replace(&kyber_ct, &kyber_ct_len, kem->length_ciphertext);
  alloc_replace(&kyber_k, &kyber_k_len, kem->length_shared_secret);
  return OQS_KEM_encaps(kem, kyber_ct, kyber_k, pk);
}

EXPORT int kyber_decaps(uint8_t *sk, size_t sk_len, uint8_t *ct, size_t ct_len) {
  ensure_kem();
  if (!kem || sk_len != kem->length_secret_key || ct_len != kem->length_ciphertext) return 2;
  alloc_replace(&kyber_k, &kyber_k_len, kem->length_shared_secret);
  return OQS_KEM_decaps(kem, kyber_k, ct, sk);
}

// getters for JS
EXPORT uint8_t* get_dili_pk_ptr(void) { return dili_pk; }
EXPORT size_t get_dili_pk_len(void) { return dili_pk_len; }
EXPORT uint8_t* get_dili_sk_ptr(void){ return dili_sk; }
EXPORT size_t get_dili_sk_len(void){ return dili_sk_len; }
EXPORT uint8_t* get_dili_sig_ptr(void){ return dili_sig; }
EXPORT size_t get_dili_sig_len(void){ return dili_sig_len; }

EXPORT uint8_t* get_kyber_pk_ptr(void){ return kyber_pk; }
EXPORT size_t get_kyber_pk_len(void){ return kyber_pk_len; }
EXPORT uint8_t* get_kyber_sk_ptr(void){ return kyber_sk; }
EXPORT size_t get_kyber_sk_len(void){ return kyber_sk_len; }
EXPORT uint8_t* get_kyber_ct_ptr(void){ return kyber_ct; }
EXPORT size_t get_kyber_ct_len(void){ return kyber_ct_len; }
EXPORT uint8_t* get_kyber_k_ptr(void){ return kyber_k; }
EXPORT size_t get_kyber_k_len(void){ return kyber_k_len; }
