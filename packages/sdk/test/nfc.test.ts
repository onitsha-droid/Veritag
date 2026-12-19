import { Buffer } from "buffer";
import { describe, expect, it } from "vitest";
import {
  VeritagError,
  aes128Cmac,
  aes128EncryptBlock,
  decodeNdefUriRecord,
  encodeNdefUriRecord,
  parseSunParams,
  verifyNtag424Sun,
} from "../src/index.js";

function computeTestSunPayload(params: {
  uid: Buffer;
  counter: number;
  metaKey: Buffer;
  fileKey: Buffer;
}): { piccData: Buffer; cmac: Buffer } {
  const ctrBuf = Buffer.from([
    params.counter & 0xff,
    (params.counter >> 8) & 0xff,
    (params.counter >> 16) & 0xff,
  ]);
  const plain = Buffer.concat([
    Buffer.from([0xc7]),
    params.uid,
    ctrBuf,
    Buffer.alloc(5, 0x00),
  ]);
  // AES-128-CBC with zero IV for 1 block is identical to AES-128-ECB on plain
  const piccData = aes128EncryptBlock(plain, params.metaKey);

  const sv2 = Buffer.concat([
    Buffer.from("3cc300010080", "hex"),
    params.uid,
    ctrBuf,
  ]);
  const sesMacKey = aes128Cmac(params.fileKey, sv2);
  const fullMac = aes128Cmac(sesMacKey, Buffer.alloc(0));
  const cmac = Buffer.from([
    fullMac[1]!,
    fullMac[3]!,
    fullMac[5]!,
    fullMac[7]!,
    fullMac[9]!,
    fullMac[11]!,
    fullMac[13]!,
    fullMac[15]!,
  ]);

  return { piccData, cmac };
}

describe("@veritag/sdk NFC NDEF & NTAG 424 DNA SUN", () => {
  it("encodes and decodes NDEF URI records with NFC Forum URI identifier codes", () => {
    const cases: Array<[string, number]> = [
      ["http://veritag.app/v/1", 0x03],
      ["https://veritag.app/v/1", 0x04],
      ["https://www.veritag.app/v/1", 0x02],
      ["http://www.veritag.app/v/1", 0x01],
      ["tel:+15551234567", 0x05],
      ["urn:nfc:ext:veritag", 0x23],
      ["custom://scheme/path", 0x00],
    ];

    for (const [uri, expectedCode] of cases) {
      const encoded = encodeNdefUriRecord(uri);
      expect(encoded[0]).toBe(0xd1);
      expect(encoded[3]).toBe(0x55);
      expect(encoded[4]).toBe(expectedCode);
      expect(decodeNdefUriRecord(encoded)).toBe(uri);
    }

    // Long record (> 255 bytes payload)
    const longUri = "https://veritag.app/v/" + "a".repeat(300);
    const longEncoded = encodeNdefUriRecord(longUri);
    expect(longEncoded[0]).toBe(0xc1);
    expect(decodeNdefUriRecord(longEncoded)).toBe(longUri);

    expect(() => encodeNdefUriRecord("")).toThrowError(VeritagError);
    expect(() => decodeNdefUriRecord(Buffer.from([0xd1, 0x01]))).toThrowError(VeritagError);
    expect(() => decodeNdefUriRecord(Buffer.from([0xd1, 0x01, 0x02, 0x54, 0x04, 0x61]))).toThrowError(
      VeritagError,
    );
  });

  it("matches RFC 4493 AES-128-CMAC test vectors", () => {
    const key = Buffer.from("2b7e151628aed2a6abf7158809cf4f3c", "hex");

    // Example 1: empty message
    expect(aes128Cmac(key, Buffer.alloc(0)).toString("hex")).toBe(
      "bb1d6929e95937287fa37d129b756746",
    );

    // Example 2: 16-byte message
    const msg16 = Buffer.from("6bc1bee22e409f96e93d7e117393172a", "hex");
    expect(aes128Cmac(key, msg16).toString("hex")).toBe("070a16b46b4d4144f79bdd9dd04a287c");
  });

  it("parses SUN query params and verifies NTAG 424 DNA piccData + cmac per AN12196", () => {
    const uid = Buffer.from("04958c7a3b6480", "hex");
    const counter = 42;
    const metaKey = Buffer.from("00112233445566778899aabbccddeeff", "hex");
    const fileKey = Buffer.from("ffeeddccbbaa99887766554433221100", "hex");

    const { piccData, cmac } = computeTestSunPayload({ uid, counter, metaKey, fileKey });
    const url = `https://veritag.app/tap?picc_data=${piccData.toString("hex")}&cmac=${cmac.toString("hex")}`;

    const parsed = parseSunParams(url);
    expect(parsed.piccData.equals(piccData)).toBe(true);
    expect(parsed.cmac.equals(cmac)).toBe(true);

    const verified = verifyNtag424Sun({
      piccData: parsed.piccData,
      cmac: parsed.cmac,
      sdmMetaReadKey: metaKey,
      sdmFileReadKey: fileKey,
    });
    expect(verified.valid).toBe(true);
    expect(verified.uid.equals(uid)).toBe(true);
    expect(verified.uidHex).toBe("04958c7a3b6480");
    expect(verified.counter).toBe(42);
    expect(verified.piccDataTag).toBe(0xc7);

    // Tampered CMAC fails verification
    const badCmac = Buffer.from(cmac);
    badCmac[0] = badCmac[0]! ^ 0xff;
    expect(
      verifyNtag424Sun({
        piccData,
        cmac: badCmac,
        sdmMetaReadKey: metaKey,
        sdmFileReadKey: fileKey,
      }).valid,
    ).toBe(false);

    // Wrong file read key fails verification
    expect(
      verifyNtag424Sun({
        piccData,
        cmac,
        sdmMetaReadKey: metaKey,
        sdmFileReadKey: Buffer.alloc(16, 0xaa),
      }).valid,
    ).toBe(false);

    // Missing or invalid SUN URL params throw VeritagError
    expect(() => parseSunParams("https://veritag.app/tap?picc_data=abcd")).toThrowError(
      VeritagError,
    );
    expect(() =>
      parseSunParams("https://veritag.app/tap?picc_data=zz&cmac=0011223344556677"),
    ).toThrowError(VeritagError);
  });
});
