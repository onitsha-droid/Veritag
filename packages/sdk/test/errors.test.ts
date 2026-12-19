import { Buffer } from "buffer";
import { describe, expect, it } from "vitest";
import {
  MerkleTree,
  VeritagError,
  computeLeaf,
  derSignatureToCompactLowS,
  extractP256UncompressedPublicKey,
  generateQrSvg,
  hexToBytes32,
  parseAuthenticatorDataFlags,
  parseBatchIngestion,
  parseContractError,
  sha256,
} from "../src/index.js";

describe("@veritag/sdk VeritagError & parseContractError", () => {
  it("constructs VeritagError with typed code, details, and optional cause", () => {
    const rootCause = new Error("underlying failure");
    const err = new VeritagError("failed", "CONTRACT_ERROR", { step: 1 }, rootCause);

    expect(err).toBeInstanceOf(Error);
    expect(err).toBeInstanceOf(VeritagError);
    expect(err.name).toBe("VeritagError");
    expect(err.code).toBe("CONTRACT_ERROR");
    expect(err.details).toEqual({ step: 1 });
    expect(err.cause).toBe(rootCause);
  });

  it("maps Soroban Error(Contract, #N) across registry, passkey_account, and account_factory", () => {
    const reg9 = parseContractError(new Error("HostError: Error(Contract, #9)"));
    expect(reg9).toBeInstanceOf(VeritagError);
    expect(reg9.code).toBe("CONTRACT_ERROR");
    expect(reg9.message).toContain("InvalidProof");
    expect(reg9.details).toMatchObject({
      contract: "registry",
      contractErrorCode: 9,
      contractErrorName: "InvalidProof",
    });

    const reg26 = parseContractError("Transaction failed: Error(Contract, #26)", "registry");
    expect(reg26.code).toBe("CONTRACT_ERROR");
    expect(reg26.message).toContain("WarrantyLimitReached");

    const acct3 = parseContractError(new Error("Error(Contract, #3)"), "passkey_account");
    expect(acct3.code).toBe("CONTRACT_ERROR");
    expect(acct3.message).toContain("UserNotPresent");

    const fact2 = parseContractError(new Error("Error(Contract, #2)"), "account_factory");
    expect(fact2.code).toBe("CONTRACT_ERROR");
    expect(fact2.message).toContain("InvalidPublicKey");

    const unknownNum = parseContractError(new Error("Error(Contract, #999)"), "registry");
    expect(unknownNum.code).toBe("UNKNOWN_CONTRACT_ERROR");
    expect(unknownNum.details).toMatchObject({ contract: "registry", contractErrorCode: 999 });

    const nonContract = parseContractError(new Error("Network timeout"));
    expect(nonContract.code).toBe("UNKNOWN_CONTRACT_ERROR");
    expect(nonContract.message).toBe("Network timeout");

    // Passes through existing VeritagError unchanged
    expect(parseContractError(reg9)).toBe(reg9);
  });

  it("throws VeritagError consistently across merkle, qr-svg, webauthn, and ingestion", () => {
    // merkle.ts
    expect(() => hexToBytes32("deadbeef")).toThrowError(VeritagError);
    expect(() => computeLeaf(Buffer.alloc(16), Buffer.alloc(32))).toThrowError(VeritagError);
    expect(() => new MerkleTree([])).toThrowError(VeritagError);
    expect(() => new MerkleTree([Buffer.alloc(10)])).toThrowError(VeritagError);
    const tree = new MerkleTree([sha256("a")]);
    expect(() => tree.getProof(5)).toThrowError(VeritagError);

    // qr-svg.ts
    expect(() => generateQrSvg("x".repeat(500))).toThrowError(VeritagError);

    // webauthn.ts
    expect(() => extractP256UncompressedPublicKey(Buffer.alloc(10))).toThrowError(VeritagError);
    expect(() => derSignatureToCompactLowS(Buffer.from([0x00, 0x01]))).toThrowError(VeritagError);
    expect(() => parseAuthenticatorDataFlags(Buffer.alloc(10))).toThrowError(VeritagError);

    // ingestion.ts
    expect(() => parseBatchIngestion("{invalid json")).toThrowError(VeritagError);
    expect(() => parseBatchIngestion('{"units": "not-an-array"}')).toThrowError(VeritagError);
  });
});
