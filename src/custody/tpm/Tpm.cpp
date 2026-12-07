// SPDX-License-Identifier: GPL-3.0-or-later
#include "Tpm.hpp"

#include <cstring>
#include <tss2/tss2_esys.h>
#include <tss2/tss2_mu.h>
#include <tss2/tss2_tctildr.h>
#include <vector>

namespace bsecret::tpm {

namespace {

constexpr size_t kMaxPin = 32;

std::unexpected<Error> tpmFail(TSS2_RC rc)
{
    return fail(Errc::Tpm, static_cast<long>(rc));
}

// A TPM response code from Unseal or Load, as the custody reports it.
std::unexpected<Error> unsealFail(TSS2_RC rc)
{
    if ((rc & TSS2_RC_LAYER_MASK) == TSS2_TPM_RC_LAYER) {
        if (rc == TPM2_RC_LOCKOUT)
            return fail(Errc::PinBlocked);
        const TSS2_RC code = rc & (TPM2_RC_FMT1 | 0x3F); // drop the handle/session/parameter number
        if ((rc & TPM2_RC_FMT1) && (code == TPM2_RC_AUTH_FAIL || code == TPM2_RC_BAD_AUTH))
            return fail(Errc::PinRefused);
        if ((rc & TPM2_RC_FMT1) && code == TPM2_RC_INTEGRITY)
            return fail(Errc::AuthFailed);
    }
    return tpmFail(rc);
}

template <typename T>
void wipeStruct(T &value)
{
    wipe({ reinterpret_cast<uint8_t *>(&value), sizeof value });
}

// One ESYS context; transient objects and sessions are flushed when it goes.
class Tpm
{
public:
    Tpm() = default;
    Tpm(const Tpm &) = delete;
    Tpm &operator=(const Tpm &) = delete;
    ~Tpm()
    {
        for (auto h = m_flush.rbegin(); h != m_flush.rend(); ++h)
            Esys_FlushContext(m_esys, *h);
        if (m_esys)
            Esys_Finalize(&m_esys);
        if (m_tcti)
            Tss2_TctiLdr_Finalize(&m_tcti);
    }

    ESYS_CONTEXT *esys() const { return m_esys; }
    void flushLater(ESYS_TR handle) { m_flush.push_back(handle); }

    Result<void> connect(const std::string &tcti)
    {
        TSS2_RC rc = Tss2_TctiLdr_Initialize(tcti.empty() ? nullptr : tcti.c_str(), &m_tcti);
        if (rc != TSS2_RC_SUCCESS)
            return tpmFail(rc);
        rc = Esys_Initialize(&m_esys, m_tcti, nullptr);
        if (rc != TSS2_RC_SUCCESS)
            return tpmFail(rc);
        return {};
    }

    // The storage primary from a fixed template: ECC NIST P-384 with AES-256-CFB (restricted decrypt,
    // noDA, empty unique), the curve and key size NSA's CNSA guidance asks for since P-256 was reported
    // broken (2026-12). Deterministic: the owner seed and the template give the same key every time,
    // until the owner hierarchy is cleared. Changing the template orphans every type 3 recipient.
    Result<ESYS_TR> primary()
    {
        TPM2B_PUBLIC tmpl{};
        TPMT_PUBLIC &p = tmpl.publicArea;
        p.type = TPM2_ALG_ECC;
        p.nameAlg = TPM2_ALG_SHA256;
        p.objectAttributes = TPMA_OBJECT_FIXEDTPM | TPMA_OBJECT_FIXEDPARENT | TPMA_OBJECT_SENSITIVEDATAORIGIN
                | TPMA_OBJECT_USERWITHAUTH | TPMA_OBJECT_NODA | TPMA_OBJECT_RESTRICTED | TPMA_OBJECT_DECRYPT;
        p.parameters.eccDetail.symmetric.algorithm = TPM2_ALG_AES;
        p.parameters.eccDetail.symmetric.keyBits.aes = 256;
        p.parameters.eccDetail.symmetric.mode.aes = TPM2_ALG_CFB;
        p.parameters.eccDetail.scheme.scheme = TPM2_ALG_NULL;
        p.parameters.eccDetail.curveID = TPM2_ECC_NIST_P384;
        p.parameters.eccDetail.kdf.scheme = TPM2_ALG_NULL;
        TPM2B_SENSITIVE_CREATE none{};
        TPM2B_DATA outside{};
        TPML_PCR_SELECTION pcrs{};
        ESYS_TR handle = ESYS_TR_NONE;
        const TSS2_RC rc =
                Esys_CreatePrimary(m_esys, ESYS_TR_RH_OWNER, ESYS_TR_PASSWORD, ESYS_TR_NONE, ESYS_TR_NONE, &none, &tmpl,
                                   &outside, &pcrs, &handle, nullptr, nullptr, nullptr, nullptr);
        if (rc != TSS2_RC_SUCCESS)
            return tpmFail(rc);
        flushLater(handle);
        return handle;
    }

    // An HMAC session salted with key (so its session key is secret even to a bus observer), kept
    // open across commands and flushed with the context.
    Result<ESYS_TR> session(ESYS_TR key)
    {
        TPMT_SYM_DEF symmetric{};
        symmetric.algorithm = TPM2_ALG_AES;
        symmetric.keyBits.aes = 256;
        symmetric.mode.aes = TPM2_ALG_CFB;
        ESYS_TR handle = ESYS_TR_NONE;
        const TSS2_RC rc = Esys_StartAuthSession(m_esys, key, ESYS_TR_NONE, ESYS_TR_NONE, ESYS_TR_NONE, ESYS_TR_NONE,
                                                 nullptr, TPM2_SE_HMAC, &symmetric, TPM2_ALG_SHA256, &handle);
        if (rc != TSS2_RC_SUCCESS)
            return tpmFail(rc);
        flushLater(handle);
        return handle;
    }

    // Parameter encryption for the next command, set per command: DECRYPT encrypts its first
    // parameter, ENCRYPT the first parameter of the response.
    Result<void> protect(ESYS_TR session, TPMA_SESSION flags)
    {
        const TSS2_RC rc = Esys_TRSess_SetAttributes(m_esys, session, TPMA_SESSION_CONTINUESESSION | flags, 0xff);
        if (rc != TSS2_RC_SUCCESS)
            return tpmFail(rc);
        return {};
    }

private:
    TSS2_TCTI_CONTEXT *m_tcti = nullptr;
    ESYS_CONTEXT *m_esys = nullptr;
    std::vector<ESYS_TR> m_flush;
};

// The primary and a session salted with it.
Result<std::pair<ESYS_TR, ESYS_TR>> open(Tpm &tpm, const std::string &tcti)
{
    if (auto connected = tpm.connect(tcti); !connected)
        return std::unexpected(connected.error());
    auto primary = tpm.primary();
    if (!primary)
        return std::unexpected(primary.error());
    auto session = tpm.session(*primary);
    if (!session)
        return std::unexpected(session.error());
    return std::pair{ *primary, *session };
}

bool unmarshal(const vault::TpmBody &body, TPM2B_PUBLIC &pub, TPM2B_PRIVATE &priv)
{
    size_t at = 0;
    if (Tss2_MU_TPM2B_PUBLIC_Unmarshal(body.publicArea.data(), body.publicArea.size(), &at, &pub) != TSS2_RC_SUCCESS
        || at != body.publicArea.size())
        return false;
    at = 0;
    return Tss2_MU_TPM2B_PRIVATE_Unmarshal(body.privateArea.data(), body.privateArea.size(), &at, &priv)
            == TSS2_RC_SUCCESS
            && at == body.privateArea.size();
}

} // namespace

bool validBlobs(const vault::TpmBody &body)
{
    TPM2B_PUBLIC pub{};
    TPM2B_PRIVATE priv{};
    return unmarshal(body, pub, priv);
}

Result<vault::Recipient> wrap(const std::string &tcti, ByteView pin, const vault::VaultId &id, crypto::Key master)
{
    if (pin.empty() || pin.size() > kMaxPin)
        return fail(Errc::Malformed);
    auto kek = secureArena().allocate(crypto::kKeySize);
    if (!kek)
        return std::unexpected(kek.error());
    crypto::randomBytes(kek->span());

    Tpm tpm;
    auto handles = open(tpm, tcti);
    if (!handles)
        return std::unexpected(handles.error());
    const auto [primary, session] = *handles;
    if (auto protect = tpm.protect(session, TPMA_SESSION_DECRYPT); !protect) // the PIN and the KEK go in encrypted
        return std::unexpected(protect.error());

    TPM2B_PUBLIC tmpl{};
    tmpl.publicArea.type = TPM2_ALG_KEYEDHASH;
    tmpl.publicArea.nameAlg = TPM2_ALG_SHA256;
    tmpl.publicArea.objectAttributes = TPMA_OBJECT_FIXEDTPM | TPMA_OBJECT_FIXEDPARENT | TPMA_OBJECT_USERWITHAUTH;
    tmpl.publicArea.parameters.keyedHashDetail.scheme.scheme = TPM2_ALG_NULL;
    TPM2B_SENSITIVE_CREATE sensitive{};
    sensitive.sensitive.userAuth.size = static_cast<UINT16>(pin.size());
    std::memcpy(sensitive.sensitive.userAuth.buffer, pin.data(), pin.size());
    sensitive.sensitive.data.size = crypto::kKeySize;
    std::memcpy(sensitive.sensitive.data.buffer, kek->data(), crypto::kKeySize);
    TPM2B_DATA outside{};
    TPML_PCR_SELECTION pcrs{};
    TPM2B_PRIVATE *priv = nullptr;
    TPM2B_PUBLIC *pub = nullptr;
    const TSS2_RC rc = Esys_Create(tpm.esys(), primary, session, ESYS_TR_NONE, ESYS_TR_NONE, &sensitive, &tmpl,
                                   &outside, &pcrs, &priv, &pub, nullptr, nullptr, nullptr);
    wipeStruct(sensitive);
    if (rc != TSS2_RC_SUCCESS)
        return tpmFail(rc);

    uint8_t pubBytes[sizeof(TPM2B_PUBLIC)];
    uint8_t privBytes[sizeof(TPM2B_PRIVATE)];
    size_t pubLen = 0, privLen = 0;
    const bool marshalled = Tss2_MU_TPM2B_PUBLIC_Marshal(pub, pubBytes, sizeof pubBytes, &pubLen) == TSS2_RC_SUCCESS
            && Tss2_MU_TPM2B_PRIVATE_Marshal(priv, privBytes, sizeof privBytes, &privLen) == TSS2_RC_SUCCESS;
    Esys_Free(pub);
    Esys_Free(priv);
    if (!marshalled)
        return fail(Errc::Tpm);
    const Bytes prefix = vault::tpmPrefix({ ByteView(pubBytes, pubLen), ByteView(privBytes, privLen) });
    return vault::wrapMaster(vault::kTypeTpm, prefix, id, kek->span().first<crypto::kKeySize>(), master);
}

Result<SecureBuffer> unwrap(const std::string &tcti, ByteView pin, const vault::Recipient &r, const vault::VaultId &id)
{
    const auto body = vault::parseTpm(r);
    if (!body)
        return fail(Errc::NotFound);
    if (pin.empty() || pin.size() > kMaxPin)
        return fail(Errc::Malformed);
    TPM2B_PUBLIC pub{};
    TPM2B_PRIVATE priv{};
    if (!unmarshal(*body, pub, priv))
        return fail(Errc::Malformed);
    auto kek = secureArena().allocate(crypto::kKeySize);
    if (!kek)
        return std::unexpected(kek.error());

    Tpm tpm;
    auto handles = open(tpm, tcti);
    if (!handles)
        return std::unexpected(handles.error());
    const auto [primary, session] = *handles;
    if (auto protect = tpm.protect(session, 0); !protect)
        return std::unexpected(protect.error());
    ESYS_TR object = ESYS_TR_NONE;
    TSS2_RC rc = Esys_Load(tpm.esys(), primary, session, ESYS_TR_NONE, ESYS_TR_NONE, &priv, &pub, &object);
    if (rc != TSS2_RC_SUCCESS)
        return unsealFail(rc);
    tpm.flushLater(object);
    if (auto protect = tpm.protect(session, TPMA_SESSION_ENCRYPT); !protect) // the KEK comes back encrypted
        return std::unexpected(protect.error());

    // In an HMAC session the PIN never crosses the bus: it keys the session HMAC (and, salted,
    // only together with the secret session key).
    TPM2B_AUTH auth{};
    auth.size = static_cast<UINT16>(pin.size());
    std::memcpy(auth.buffer, pin.data(), pin.size());
    rc = Esys_TR_SetAuth(tpm.esys(), object, &auth);
    wipeStruct(auth);
    if (rc != TSS2_RC_SUCCESS)
        return tpmFail(rc);
    TPM2B_SENSITIVE_DATA *sealed = nullptr;
    rc = Esys_Unseal(tpm.esys(), object, session, ESYS_TR_NONE, ESYS_TR_NONE, &sealed);
    Esys_TR_SetAuth(tpm.esys(), object, &auth); // ESYS keeps a copy of the PIN: replace it with the empty auth
    if (rc != TSS2_RC_SUCCESS)
        return unsealFail(rc);

    const bool ok = sealed->size == crypto::kKeySize;
    if (ok)
        std::memcpy(kek->data(), sealed->buffer, crypto::kKeySize);
    wipeStruct(*sealed);
    Esys_Free(sealed);
    if (!ok)
        return fail(Errc::Malformed);
    return vault::unwrapMaster(r, id, kek->span().first<crypto::kKeySize>());
}

} // namespace bsecret::tpm
