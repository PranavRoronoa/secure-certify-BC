const { expect } = require('chai');
const { ethers } = require('hardhat');
const { loadFixture } = require('@nomicfoundation/hardhat-network-helpers');

/*
 * CertificateRegistry — Hardhat Network only.
 *
 * The suite is organised around what an attacker or a bug would have to get
 * past, not around the function list. The assertions that carry weight are the
 * refusals: a reference cannot be claimed twice, a revoked or superseded one
 * cannot be resurrected, a provider cannot touch another institution's record,
 * and nothing that reaches storage is a QR token or a name.
 */

// keccak256(qr_token). This is what the backend would compute off-chain; the
// raw token never leaves it.
const QR_TOKEN = 'qr_9f2c4a1e8b7d6503aa11';
const OTHER_TOKEN = 'qr_1122334455667788990a';
const ref = (token) => ethers.keccak256(ethers.toUtf8Bytes(token));

// A SHA-256 file fingerprint, as bytes32.
const HASH_A = '0x' + 'a1'.repeat(32);
const HASH_B = '0x' + 'b2'.repeat(32);
const HASH_C = '0x' + 'c3'.repeat(32);
const ZERO_BYTES32 = ethers.ZeroHash;
const ZERO_ADDRESS = ethers.ZeroAddress;

const CID = 'bafybeigdyrzt5sfp7udm7hu76uh7y26nf3efuylqabf3oclgtqy55fbzdi';

const Status = { None: 0n, Active: 1n, Revoked: 2n, Superseded: 3n };

async function deployFixture() {
  const [admin, provider, otherProvider, outsider] = await ethers.getSigners();
  const Registry = await ethers.getContractFactory('CertificateRegistry');
  const registry = await Registry.deploy(admin.address);
  await registry.waitForDeployment();
  return { registry, admin, provider, otherProvider, outsider };
}

async function withProviderFixture() {
  const ctx = await deployFixture();
  await ctx.registry.connect(ctx.admin).addProvider(ctx.provider.address);
  await ctx.registry.connect(ctx.admin).addProvider(ctx.otherProvider.address);
  return ctx;
}

async function withCertificateFixture() {
  const ctx = await withProviderFixture();
  const certRef = ref(QR_TOKEN);
  await ctx.registry.connect(ctx.provider).register(certRef, HASH_A, CID);
  return { ...ctx, certRef };
}

describe('CertificateRegistry', () => {
  // ---- deployment and roles ---------------------------------------------
  describe('deployment and admin roles', () => {
    it('grants the deployer-nominated admin both admin roles', async () => {
      const { registry, admin } = await loadFixture(deployFixture);
      expect(await registry.hasRole(await registry.DEFAULT_ADMIN_ROLE(), admin.address)).to.equal(true);
      expect(await registry.hasRole(await registry.ADMIN_ROLE(), admin.address)).to.equal(true);
    });

    it('does not grant PROVIDER_ROLE to the admin implicitly', async () => {
      const { registry, admin } = await loadFixture(deployFixture);
      expect(await registry.isProvider(admin.address)).to.equal(false);
    });

    it('rejects the zero address as admin', async () => {
      const Registry = await ethers.getContractFactory('CertificateRegistry');
      await expect(Registry.deploy(ZERO_ADDRESS)).to.be.revertedWithCustomError(
        Registry, 'ZeroAddress');
    });

    it('puts PROVIDER_ROLE under ADMIN_ROLE, not DEFAULT_ADMIN_ROLE', async () => {
      const { registry } = await loadFixture(deployFixture);
      expect(await registry.getRoleAdmin(await registry.PROVIDER_ROLE()))
        .to.equal(await registry.ADMIN_ROLE());
    });

    it('starts unpaused and empty', async () => {
      const { registry } = await loadFixture(deployFixture);
      expect(await registry.paused()).to.equal(false);
      expect(await registry.totalCertificates()).to.equal(0n);
    });
  });

  // ---- provider registry -------------------------------------------------
  describe('provider registration and removal', () => {
    it('lets an admin add a provider and emits ProviderAdded', async () => {
      const { registry, admin, provider } = await loadFixture(deployFixture);
      await expect(registry.connect(admin).addProvider(provider.address))
        .to.emit(registry, 'ProviderAdded').withArgs(provider.address, admin.address);
      expect(await registry.isProvider(provider.address)).to.equal(true);
    });

    it('lets an admin remove a provider and emits ProviderRemoved', async () => {
      const { registry, admin, provider } = await loadFixture(withProviderFixture);
      await expect(registry.connect(admin).removeProvider(provider.address))
        .to.emit(registry, 'ProviderRemoved').withArgs(provider.address, admin.address);
      expect(await registry.isProvider(provider.address)).to.equal(false);
    });

    it('refuses the zero address as a provider', async () => {
      const { registry, admin } = await loadFixture(deployFixture);
      await expect(registry.connect(admin).addProvider(ZERO_ADDRESS))
        .to.be.revertedWithCustomError(registry, 'ZeroAddress');
      await expect(registry.connect(admin).removeProvider(ZERO_ADDRESS))
        .to.be.revertedWithCustomError(registry, 'ZeroAddress');
    });

    it('refuses a non-admin adding a provider', async () => {
      const { registry, outsider, provider } = await loadFixture(deployFixture);
      await expect(registry.connect(outsider).addProvider(provider.address))
        .to.be.revertedWithCustomError(registry, 'AccessControlUnauthorizedAccount');
    });

    it('refuses a PROVIDER adding another provider - issuing is not administering', async () => {
      const { registry, provider, outsider } = await loadFixture(withProviderFixture);
      await expect(registry.connect(provider).addProvider(outsider.address))
        .to.be.revertedWithCustomError(registry, 'AccessControlUnauthorizedAccount');
    });

    it('refuses a non-admin removing a provider', async () => {
      const { registry, outsider, provider } = await loadFixture(withProviderFixture);
      await expect(registry.connect(outsider).removeProvider(provider.address))
        .to.be.revertedWithCustomError(registry, 'AccessControlUnauthorizedAccount');
    });

    it('leaves already-issued certificates valid after the issuer is removed', async () => {
      const { registry, admin, provider, certRef } = await loadFixture(withCertificateFixture);
      await registry.connect(admin).removeProvider(provider.address);
      expect(await registry.isActive(certRef)).to.equal(true);
      const record = await registry.getCertificate(certRef);
      expect(record.issuer).to.equal(provider.address);
    });

    it('stops a removed provider from issuing anything new', async () => {
      const { registry, admin, provider } = await loadFixture(withProviderFixture);
      await registry.connect(admin).removeProvider(provider.address);
      await expect(registry.connect(provider).register(ref(OTHER_TOKEN), HASH_A, ''))
        .to.be.revertedWithCustomError(registry, 'AccessControlUnauthorizedAccount');
    });
  });

  // ---- registration ------------------------------------------------------
  describe('registration', () => {
    it('registers a certificate and emits Registered', async () => {
      const { registry, provider } = await loadFixture(withProviderFixture);
      const certRef = ref(QR_TOKEN);
      const tx = await registry.connect(provider).register(certRef, HASH_A, CID);
      const block = await ethers.provider.getBlock(tx.blockNumber);
      await expect(tx).to.emit(registry, 'Registered')
        .withArgs(certRef, HASH_A, provider.address, CID, block.timestamp);
    });

    it('records the issuer as msg.sender - an issuer cannot be spoofed', async () => {
      const { registry, provider, certRef } = await loadFixture(withCertificateFixture);
      const record = await registry.getCertificate(certRef);
      expect(record.issuer).to.equal(provider.address);
    });

    it('marks a fresh registration Active', async () => {
      const { registry, certRef } = await loadFixture(withCertificateFixture);
      expect((await registry.getCertificate(certRef)).status).to.equal(Status.Active);
      expect(await registry.isActive(certRef)).to.equal(true);
    });

    it('accepts an empty CID - it is optional', async () => {
      const { registry, provider } = await loadFixture(withProviderFixture);
      const certRef = ref(OTHER_TOKEN);
      await expect(registry.connect(provider).register(certRef, HASH_A, ''))
        .to.emit(registry, 'Registered');
      expect((await registry.getCertificate(certRef)).cid).to.equal('');
    });

    it('tracks references in registration order', async () => {
      const { registry, provider } = await loadFixture(withProviderFixture);
      const first = ref(QR_TOKEN);
      const second = ref(OTHER_TOKEN);
      await registry.connect(provider).register(first, HASH_A, '');
      await registry.connect(provider).register(second, HASH_B, '');
      expect(await registry.totalCertificates()).to.equal(2n);
      expect(await registry.referenceAt(0)).to.equal(first);
      expect(await registry.referenceAt(1)).to.equal(second);
    });

    it('refuses a duplicate reference', async () => {
      const { registry, provider, certRef } = await loadFixture(withCertificateFixture);
      await expect(registry.connect(provider).register(certRef, HASH_B, ''))
        .to.be.revertedWithCustomError(registry, 'AlreadyRegistered').withArgs(certRef);
    });

    it('refuses a duplicate reference even from a different provider', async () => {
      const { registry, otherProvider, certRef } = await loadFixture(withCertificateFixture);
      await expect(registry.connect(otherProvider).register(certRef, HASH_B, ''))
        .to.be.revertedWithCustomError(registry, 'AlreadyRegistered').withArgs(certRef);
    });

    it('refuses a zero reference', async () => {
      const { registry, provider } = await loadFixture(withProviderFixture);
      await expect(registry.connect(provider).register(ZERO_BYTES32, HASH_A, ''))
        .to.be.revertedWithCustomError(registry, 'ZeroReference');
    });

    it('refuses a zero fingerprint', async () => {
      const { registry, provider } = await loadFixture(withProviderFixture);
      await expect(registry.connect(provider).register(ref(QR_TOKEN), ZERO_BYTES32, ''))
        .to.be.revertedWithCustomError(registry, 'ZeroHash');
    });

    it('refuses registration by a non-provider', async () => {
      const { registry, outsider } = await loadFixture(withProviderFixture);
      await expect(registry.connect(outsider).register(ref(QR_TOKEN), HASH_A, ''))
        .to.be.revertedWithCustomError(registry, 'AccessControlUnauthorizedAccount');
    });

    it('refuses registration by the admin, who is not a provider', async () => {
      const { registry, admin } = await loadFixture(withProviderFixture);
      await expect(registry.connect(admin).register(ref(QR_TOKEN), HASH_A, ''))
        .to.be.revertedWithCustomError(registry, 'AccessControlUnauthorizedAccount');
    });
  });

  // ---- verification ------------------------------------------------------
  describe('verification', () => {
    it('returns the full current state', async () => {
      const { registry, provider, certRef } = await loadFixture(withCertificateFixture);
      const v = await registry.verify(certRef);
      expect(v.sha256Hash).to.equal(HASH_A);
      expect(v.issuer).to.equal(provider.address);
      expect(v.status).to.equal(Status.Active);
      expect(v.cid).to.equal(CID);
      expect(v.supersededBy).to.equal(ZERO_BYTES32);
      expect(v.supersedes).to.equal(ZERO_BYTES32);
      expect(v.issuedAt).to.be.greaterThan(0n);
    });

    it('returns Status.None with zeroed fields for an unknown reference', async () => {
      const { registry } = await loadFixture(withCertificateFixture);
      const v = await registry.verify(ref('never-registered'));
      expect(v.status).to.equal(Status.None);
      expect(v.sha256Hash).to.equal(ZERO_BYTES32);
      expect(v.issuer).to.equal(ZERO_ADDRESS);
      expect(await registry.isActive(ref('never-registered'))).to.equal(false);
    });

    it('matches() is true only for the right hash on an active record', async () => {
      const { registry, certRef } = await loadFixture(withCertificateFixture);
      expect(await registry.matches(certRef, HASH_A)).to.equal(true);
      expect(await registry.matches(certRef, HASH_B)).to.equal(false);
    });

    it('matches() refuses a zero candidate hash', async () => {
      const { registry, certRef } = await loadFixture(withCertificateFixture);
      expect(await registry.matches(certRef, ZERO_BYTES32)).to.equal(false);
    });

    it('matches() is false for an unknown reference', async () => {
      const { registry } = await loadFixture(withCertificateFixture);
      expect(await registry.matches(ref('nope'), HASH_A)).to.equal(false);
    });

    it('verification costs no gas - it is a view call', async () => {
      const { registry, certRef } = await loadFixture(withCertificateFixture);
      // staticCall succeeding without a transaction is the proof; a state-
      // changing function would need one.
      const v = await registry.verify.staticCall(certRef);
      expect(v.status).to.equal(Status.Active);
      expect(registry.interface.getFunction('verify').stateMutability).to.equal('view');
      expect(registry.interface.getFunction('matches').stateMutability).to.equal('view');
      expect(registry.interface.getFunction('isActive').stateMutability).to.equal('view');
    });
  });

  // ---- revocation --------------------------------------------------------
  describe('revocation', () => {
    it('lets the issuer revoke and emits Revoked', async () => {
      const { registry, provider, certRef } = await loadFixture(withCertificateFixture);
      await expect(registry.connect(provider).revoke(certRef))
        .to.emit(registry, 'Revoked');
      expect((await registry.getCertificate(certRef)).status).to.equal(Status.Revoked);
      expect(await registry.isActive(certRef)).to.equal(false);
    });

    it('lets an admin revoke another issuer\'s certificate', async () => {
      const { registry, admin, certRef } = await loadFixture(withCertificateFixture);
      await expect(registry.connect(admin).revoke(certRef)).to.emit(registry, 'Revoked');
      expect((await registry.getCertificate(certRef)).status).to.equal(Status.Revoked);
    });

    it('refuses revocation by another registered provider', async () => {
      const { registry, otherProvider, certRef } = await loadFixture(withCertificateFixture);
      await expect(registry.connect(otherProvider).revoke(certRef))
        .to.be.revertedWithCustomError(registry, 'NotAuthorizedForCertificate')
        .withArgs(certRef, otherProvider.address);
    });

    it('refuses revocation by an outsider', async () => {
      const { registry, outsider, certRef } = await loadFixture(withCertificateFixture);
      await expect(registry.connect(outsider).revoke(certRef))
        .to.be.revertedWithCustomError(registry, 'NotAuthorizedForCertificate');
    });

    it('refuses revoking an unregistered reference', async () => {
      const { registry, provider } = await loadFixture(withProviderFixture);
      const unknown = ref('unknown');
      await expect(registry.connect(provider).revoke(unknown))
        .to.be.revertedWithCustomError(registry, 'NotRegistered').withArgs(unknown);
    });

    it('refuses double revocation', async () => {
      const { registry, provider, certRef } = await loadFixture(withCertificateFixture);
      await registry.connect(provider).revoke(certRef);
      await expect(registry.connect(provider).revoke(certRef))
        .to.be.revertedWithCustomError(registry, 'NotActive')
        .withArgs(certRef, Status.Revoked);
    });

    it('preserves the fingerprint, issuer and issue time after revocation', async () => {
      const { registry, provider, certRef } = await loadFixture(withCertificateFixture);
      const before = await registry.getCertificate(certRef);
      await registry.connect(provider).revoke(certRef);
      const after = await registry.getCertificate(certRef);
      expect(after.sha256Hash).to.equal(before.sha256Hash);
      expect(after.issuer).to.equal(before.issuer);
      expect(after.issuedAt).to.equal(before.issuedAt);
      expect(after.cid).to.equal(before.cid);
    });

    it('matches() goes false once revoked, even for the correct hash', async () => {
      const { registry, provider, certRef } = await loadFixture(withCertificateFixture);
      await registry.connect(provider).revoke(certRef);
      expect(await registry.matches(certRef, HASH_A)).to.equal(false);
    });

    it('a revoked reference can NEVER be re-registered', async () => {
      const { registry, provider, certRef } = await loadFixture(withCertificateFixture);
      await registry.connect(provider).revoke(certRef);
      await expect(registry.connect(provider).register(certRef, HASH_B, ''))
        .to.be.revertedWithCustomError(registry, 'AlreadyRegistered').withArgs(certRef);
    });

    it('a revoked certificate cannot be superseded back into currency', async () => {
      const { registry, provider, certRef } = await loadFixture(withCertificateFixture);
      await registry.connect(provider).revoke(certRef);
      await expect(registry.connect(provider).supersede(certRef, ref(OTHER_TOKEN), HASH_B, ''))
        .to.be.revertedWithCustomError(registry, 'NotActive')
        .withArgs(certRef, Status.Revoked);
    });
  });

  // ---- supersession ------------------------------------------------------
  describe('correction and replacement', () => {
    it('supersedes and emits both Registered and Superseded', async () => {
      const { registry, provider, certRef } = await loadFixture(withCertificateFixture);
      const newRef = ref(OTHER_TOKEN);
      const tx = await registry.connect(provider).supersede(certRef, newRef, HASH_B, CID);
      await expect(tx).to.emit(registry, 'Registered')
        .withArgs(newRef, HASH_B, provider.address, CID, await time(tx));
      await expect(tx).to.emit(registry, 'Superseded')
        .withArgs(certRef, newRef, provider.address, await time(tx));
    });

    it('links old to new in both directions', async () => {
      const { registry, provider, certRef } = await loadFixture(withCertificateFixture);
      const newRef = ref(OTHER_TOKEN);
      await registry.connect(provider).supersede(certRef, newRef, HASH_B, '');
      expect((await registry.getCertificate(certRef)).supersededBy).to.equal(newRef);
      expect((await registry.getCertificate(newRef)).supersedes).to.equal(certRef);
    });

    it('leaves the old record Superseded and the new one Active', async () => {
      const { registry, provider, certRef } = await loadFixture(withCertificateFixture);
      const newRef = ref(OTHER_TOKEN);
      await registry.connect(provider).supersede(certRef, newRef, HASH_B, '');
      expect((await registry.getCertificate(certRef)).status).to.equal(Status.Superseded);
      expect((await registry.getCertificate(newRef)).status).to.equal(Status.Active);
      expect(await registry.isActive(certRef)).to.equal(false);
      expect(await registry.isActive(newRef)).to.equal(true);
    });

    it('keeps the OLD fingerprint and issuer queryable after supersession', async () => {
      const { registry, provider, certRef } = await loadFixture(withCertificateFixture);
      await registry.connect(provider).supersede(certRef, ref(OTHER_TOKEN), HASH_B, '');
      const old = await registry.getCertificate(certRef);
      expect(old.sha256Hash).to.equal(HASH_A);
      expect(old.issuer).to.equal(provider.address);
      expect(old.issuedAt).to.be.greaterThan(0n);
    });

    it('the old registration event survives in the immutable log', async () => {
      const { registry, provider, certRef } = await loadFixture(withCertificateFixture);
      await registry.connect(provider).supersede(certRef, ref(OTHER_TOKEN), HASH_B, '');
      const events = await registry.queryFilter(registry.filters.Registered(certRef));
      expect(events.length).to.equal(1);
      expect(events[0].args.sha256Hash).to.equal(HASH_A);
    });

    it('lets an admin supersede another issuer\'s certificate', async () => {
      const { registry, admin, certRef } = await loadFixture(withCertificateFixture);
      await expect(registry.connect(admin).supersede(certRef, ref(OTHER_TOKEN), HASH_B, ''))
        .to.emit(registry, 'Superseded');
    });

    it('records the ADMIN as issuer of the replacement when an admin supersedes', async () => {
      // Worth pinning: the replacement's issuer is msg.sender, so an
      // admin-driven correction is attributable to the admin, not silently
      // attributed to the original provider.
      const { registry, admin, certRef } = await loadFixture(withCertificateFixture);
      const newRef = ref(OTHER_TOKEN);
      await registry.connect(admin).supersede(certRef, newRef, HASH_B, '');
      expect((await registry.getCertificate(newRef)).issuer).to.equal(admin.address);
    });

    it('refuses supersession by another registered provider', async () => {
      const { registry, otherProvider, certRef } = await loadFixture(withCertificateFixture);
      await expect(registry.connect(otherProvider).supersede(certRef, ref(OTHER_TOKEN), HASH_B, ''))
        .to.be.revertedWithCustomError(registry, 'NotAuthorizedForCertificate');
    });

    it('refuses supersession by an outsider', async () => {
      const { registry, outsider, certRef } = await loadFixture(withCertificateFixture);
      await expect(registry.connect(outsider).supersede(certRef, ref(OTHER_TOKEN), HASH_B, ''))
        .to.be.revertedWithCustomError(registry, 'NotAuthorizedForCertificate');
    });

    it('refuses a new reference that already exists', async () => {
      const { registry, provider, certRef } = await loadFixture(withCertificateFixture);
      const taken = ref(OTHER_TOKEN);
      await registry.connect(provider).register(taken, HASH_C, '');
      await expect(registry.connect(provider).supersede(certRef, taken, HASH_B, ''))
        .to.be.revertedWithCustomError(registry, 'AlreadyRegistered').withArgs(taken);
    });

    it('leaves the original untouched when the replacement is rejected', async () => {
      const { registry, provider, certRef } = await loadFixture(withCertificateFixture);
      const taken = ref(OTHER_TOKEN);
      await registry.connect(provider).register(taken, HASH_C, '');
      await expect(registry.connect(provider).supersede(certRef, taken, HASH_B, '')).to.be.reverted;
      // The whole transaction reverted, so the original is still current.
      expect((await registry.getCertificate(certRef)).status).to.equal(Status.Active);
      expect((await registry.getCertificate(certRef)).supersededBy).to.equal(ZERO_BYTES32);
    });

    it('refuses superseding a reference by itself', async () => {
      const { registry, provider, certRef } = await loadFixture(withCertificateFixture);
      await expect(registry.connect(provider).supersede(certRef, certRef, HASH_B, ''))
        .to.be.revertedWithCustomError(registry, 'SameReference');
    });

    it('refuses superseding an unregistered reference', async () => {
      const { registry, provider } = await loadFixture(withProviderFixture);
      const unknown = ref('unknown');
      await expect(registry.connect(provider).supersede(unknown, ref(OTHER_TOKEN), HASH_B, ''))
        .to.be.revertedWithCustomError(registry, 'NotRegistered').withArgs(unknown);
    });

    it('refuses a zero replacement reference or hash', async () => {
      const { registry, provider, certRef } = await loadFixture(withCertificateFixture);
      await expect(registry.connect(provider).supersede(certRef, ZERO_BYTES32, HASH_B, ''))
        .to.be.revertedWithCustomError(registry, 'ZeroReference');
      await expect(registry.connect(provider).supersede(certRef, ref(OTHER_TOKEN), ZERO_BYTES32, ''))
        .to.be.revertedWithCustomError(registry, 'ZeroHash');
    });

    it('a superseded reference can NEVER be re-registered', async () => {
      const { registry, provider, certRef } = await loadFixture(withCertificateFixture);
      await registry.connect(provider).supersede(certRef, ref(OTHER_TOKEN), HASH_B, '');
      await expect(registry.connect(provider).register(certRef, HASH_C, ''))
        .to.be.revertedWithCustomError(registry, 'AlreadyRegistered').withArgs(certRef);
    });

    it('a superseded certificate cannot be superseded again', async () => {
      const { registry, provider, certRef } = await loadFixture(withCertificateFixture);
      await registry.connect(provider).supersede(certRef, ref(OTHER_TOKEN), HASH_B, '');
      await expect(registry.connect(provider).supersede(certRef, ref('third'), HASH_C, ''))
        .to.be.revertedWithCustomError(registry, 'NotActive').withArgs(certRef, Status.Superseded);
    });

    it('a superseded certificate cannot be revoked back into a different state', async () => {
      const { registry, provider, certRef } = await loadFixture(withCertificateFixture);
      await registry.connect(provider).supersede(certRef, ref(OTHER_TOKEN), HASH_B, '');
      await expect(registry.connect(provider).revoke(certRef))
        .to.be.revertedWithCustomError(registry, 'NotActive').withArgs(certRef, Status.Superseded);
    });

    it('supports a chain of corrections, each linked to the last', async () => {
      const { registry, provider, certRef } = await loadFixture(withCertificateFixture);
      const second = ref(OTHER_TOKEN);
      const third = ref('qr_third_generation_0001');
      await registry.connect(provider).supersede(certRef, second, HASH_B, '');
      await registry.connect(provider).supersede(second, third, HASH_C, '');
      expect((await registry.getCertificate(certRef)).supersededBy).to.equal(second);
      expect((await registry.getCertificate(second)).supersededBy).to.equal(third);
      expect((await registry.getCertificate(second)).supersedes).to.equal(certRef);
      expect((await registry.getCertificate(third)).supersedes).to.equal(second);
      expect(await registry.isActive(third)).to.equal(true);
      expect(await registry.totalCertificates()).to.equal(3n);
    });

    it('the replacement can itself be revoked', async () => {
      const { registry, provider, certRef } = await loadFixture(withCertificateFixture);
      const newRef = ref(OTHER_TOKEN);
      await registry.connect(provider).supersede(certRef, newRef, HASH_B, '');
      await registry.connect(provider).revoke(newRef);
      expect((await registry.getCertificate(newRef)).status).to.equal(Status.Revoked);
      expect((await registry.getCertificate(certRef)).status).to.equal(Status.Superseded);
    });
  });

  // ---- pause -------------------------------------------------------------
  describe('pause and unpause', () => {
    it('lets an admin pause and unpause', async () => {
      const { registry, admin } = await loadFixture(withProviderFixture);
      await registry.connect(admin).pause();
      expect(await registry.paused()).to.equal(true);
      await registry.connect(admin).unpause();
      expect(await registry.paused()).to.equal(false);
    });

    it('refuses pause by a non-admin, including a provider', async () => {
      const { registry, provider, outsider } = await loadFixture(withProviderFixture);
      await expect(registry.connect(provider).pause())
        .to.be.revertedWithCustomError(registry, 'AccessControlUnauthorizedAccount');
      await expect(registry.connect(outsider).pause())
        .to.be.revertedWithCustomError(registry, 'AccessControlUnauthorizedAccount');
    });

    it('blocks register, revoke and supersede while paused', async () => {
      const { registry, admin, provider, certRef } = await loadFixture(withCertificateFixture);
      await registry.connect(admin).pause();
      await expect(registry.connect(provider).register(ref(OTHER_TOKEN), HASH_B, ''))
        .to.be.revertedWithCustomError(registry, 'EnforcedPause');
      await expect(registry.connect(provider).revoke(certRef))
        .to.be.revertedWithCustomError(registry, 'EnforcedPause');
      await expect(registry.connect(provider).supersede(certRef, ref(OTHER_TOKEN), HASH_B, ''))
        .to.be.revertedWithCustomError(registry, 'EnforcedPause');
    });

    it('KEEPS verification readable while paused', async () => {
      const { registry, admin, certRef } = await loadFixture(withCertificateFixture);
      await registry.connect(admin).pause();
      const v = await registry.verify(certRef);
      expect(v.status).to.equal(Status.Active);
      expect(v.sha256Hash).to.equal(HASH_A);
      expect(await registry.matches(certRef, HASH_A)).to.equal(true);
      expect(await registry.isActive(certRef)).to.equal(true);
      expect(await registry.totalCertificates()).to.equal(1n);
    });

    it('still allows provider administration while paused', async () => {
      // Deliberate: an incident may be exactly when an issuer's authority has
      // to be withdrawn, and pausing writes must not block that.
      const { registry, admin, outsider } = await loadFixture(withProviderFixture);
      await registry.connect(admin).pause();
      await expect(registry.connect(admin).addProvider(outsider.address))
        .to.emit(registry, 'ProviderAdded');
    });

    it('resumes normal operation after unpause', async () => {
      const { registry, admin, provider } = await loadFixture(withProviderFixture);
      await registry.connect(admin).pause();
      await registry.connect(admin).unpause();
      await expect(registry.connect(provider).register(ref(QR_TOKEN), HASH_A, ''))
        .to.emit(registry, 'Registered');
    });
  });

  // ---- privacy -----------------------------------------------------------
  describe('no raw QR token or PII reaches the chain', () => {
    it('the reference stored is the keccak256 digest, not the token', async () => {
      const { registry, provider } = await loadFixture(withProviderFixture);
      const certRef = ref(QR_TOKEN);
      await registry.connect(provider).register(certRef, HASH_A, '');
      expect(await registry.referenceAt(0)).to.equal(certRef);
      expect(certRef).to.not.equal(ethers.hexlify(ethers.toUtf8Bytes(QR_TOKEN.padEnd(32, '\0'))));
    });

    it('the raw token appears nowhere in the transaction calldata', async () => {
      const { registry, provider } = await loadFixture(withProviderFixture);
      const tx = await registry.connect(provider).register(ref(QR_TOKEN), HASH_A, '');
      const sent = await ethers.provider.getTransaction(tx.hash);
      const hexToken = ethers.hexlify(ethers.toUtf8Bytes(QR_TOKEN)).slice(2);
      expect(sent.data.toLowerCase()).to.not.include(hexToken.toLowerCase());
    });

    it('the raw token appears nowhere in any emitted event', async () => {
      const { registry, provider } = await loadFixture(withProviderFixture);
      await registry.connect(provider).register(ref(QR_TOKEN), HASH_A, CID);
      const logs = await registry.queryFilter('*');
      const blob = JSON.stringify(logs.map((l) => ({ topics: l.topics, data: l.data })));
      const hexToken = ethers.hexlify(ethers.toUtf8Bytes(QR_TOKEN)).slice(2);
      expect(blob.toLowerCase()).to.not.include(hexToken.toLowerCase());
      expect(blob).to.not.include(QR_TOKEN);
    });

    it('the contract exposes no function that takes or returns a string token', async () => {
      const { registry } = await loadFixture(deployFixture);
      // Only the CID is a string anywhere in the ABI. Anything else taking a
      // string would be a place a token or a name could be passed in.
      const stringInputs = registry.interface.fragments
        .filter((f) => f.type === 'function')
        .flatMap((f) => (f.inputs || []).map((i) => ({ fn: f.name, name: i.name, type: i.type })))
        .filter((i) => i.type === 'string');
      expect(stringInputs.every((i) => /cid/i.test(i.name))).to.equal(true);
    });

    it('the struct carries no name, uid or owner field', async () => {
      const { registry, certRef } = await loadFixture(withCertificateFixture);
      const record = await registry.getCertificate(certRef);
      const keys = Object.keys(record.toObject());
      for (const forbidden of ['name', 'studentName', 'uid', 'studentUid', 'owner', 'email', 'qrToken']) {
        expect(keys).to.not.include(forbidden);
      }
      expect(keys.sort()).to.deep.equal([
        'cid', 'issuedAt', 'issuer', 'sha256Hash', 'status', 'supersededBy', 'supersedes', 'updatedAt',
      ]);
    });
  });

  // ---- events ------------------------------------------------------------
  describe('event completeness', () => {
    it('declares all five required events', async () => {
      const { registry } = await loadFixture(deployFixture);
      const names = registry.interface.fragments
        .filter((f) => f.type === 'event').map((f) => f.name);
      for (const required of ['Registered', 'Revoked', 'Superseded', 'ProviderAdded', 'ProviderRemoved']) {
        expect(names).to.include(required);
      }
    });

    it('a full lifecycle leaves a complete, ordered audit trail', async () => {
      const { registry, admin, provider } = await loadFixture(deployFixture);
      const first = ref(QR_TOKEN);
      const second = ref(OTHER_TOKEN);
      await registry.connect(admin).addProvider(provider.address);
      await registry.connect(provider).register(first, HASH_A, CID);
      await registry.connect(provider).supersede(first, second, HASH_B, '');
      await registry.connect(provider).revoke(second);
      await registry.connect(admin).removeProvider(provider.address);

      const logs = await registry.queryFilter('*');
      const names = logs.map((l) => l.fragment.name);

      // The registry's own five events, in order. AccessControl also emits
      // RoleGranted/RoleRevoked/RoleAdminChanged around these; those are a
      // genuine part of the audit trail and are asserted separately below
      // rather than filtered away and forgotten.
      const domain = names.filter((n) => !n.startsWith('Role'));
      expect(domain).to.deep.equal([
        'ProviderAdded', 'Registered', 'Registered', 'Superseded', 'Revoked', 'ProviderRemoved',
      ]);

      // Role changes are logged too, so an auditor can see exactly when an
      // address gained and lost the authority to issue.
      expect(names).to.include('RoleGranted');
      expect(names).to.include('RoleRevoked');
      expect(names.indexOf('RoleGranted')).to.be.lessThan(names.indexOf('ProviderAdded'));
      expect(names.lastIndexOf('RoleRevoked')).to.be.lessThan(names.indexOf('ProviderRemoved'));
    });
  });
});

// Block timestamp of a mined transaction.
async function time(tx) {
  const receipt = await tx.wait();
  const block = await ethers.provider.getBlock(receipt.blockNumber);
  return block.timestamp;
}
