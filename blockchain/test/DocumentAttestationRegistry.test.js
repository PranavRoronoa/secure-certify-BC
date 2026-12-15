const { expect } = require('chai');
const { ethers } = require('hardhat');

const b32 = (s) => ethers.keccak256(ethers.toUtf8Bytes(s));
const ZERO = ethers.ZeroHash;

describe('DocumentAttestationRegistry', () => {
  let registry;
  let admin;
  let registrar;
  let stranger;

  beforeEach(async () => {
    [admin, registrar, stranger] = await ethers.getSigners();
    const Factory = await ethers.getContractFactory('DocumentAttestationRegistry');
    registry = await Factory.deploy(admin.address);
    await registry.waitForDeployment();
    await (await registry.grantRole(await registry.REGISTRAR_ROLE(), registrar.address)).wait();
  });

  const attest = (signer, ref = 'doc') => registry
    .connect(signer)
    .attest(b32(ref), b32('file'), b32('sig'), b32('key'));

  it('stores the attestation and emits an event', async () => {
    await expect(attest(registrar)).to.emit(registry, 'DocumentAttested');
    const record = await registry.getAttestation(b32('doc'));
    expect(record.documentHash).to.equal(b32('file'));
    expect(record.signatureDigest).to.equal(b32('sig'));
    expect(record.keyFingerprint).to.equal(b32('key'));
    expect(record.registrar).to.equal(registrar.address);
    expect(record.registeredAt).to.be.greaterThan(0n);
    expect(await registry.totalAttestations()).to.equal(1n);
  });

  it('refuses callers without the registrar role', async () => {
    await expect(attest(stranger)).to.be.revertedWithCustomError(registry, 'AccessControlUnauthorizedAccount');
    await expect(attest(admin)).to.be.revertedWithCustomError(registry, 'AccessControlUnauthorizedAccount');
  });

  it('is write-once per reference', async () => {
    await (await attest(registrar)).wait();
    await expect(
      registry.connect(registrar).attest(b32('doc'), b32('other'), b32('sig'), b32('key')),
    ).to.be.revertedWithCustomError(registry, 'AlreadyAttested');
    expect((await registry.getAttestation(b32('doc'))).documentHash).to.equal(b32('file'));
  });

  it('rejects zero values', async () => {
    await expect(
      registry.connect(registrar).attest(b32('doc'), ZERO, b32('sig'), b32('key')),
    ).to.be.revertedWithCustomError(registry, 'ZeroValue');
  });

  it('returns an empty record for an unknown reference', async () => {
    expect((await registry.getAttestation(b32('nope'))).registeredAt).to.equal(0n);
  });
});
