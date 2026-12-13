/*
 * Deterministic local deployment for development.
 *
 * Deploys CertificateRegistry to whatever network Hardhat was told to use -
 * in practice `hardhat node` on 127.0.0.1:8545 - and writes an artifact the
 * Express adapter reads: address, ABI, chain id, and the account indices used.
 *
 * DETERMINISM
 * -----------
 * Hardhat Network derives its accounts from a fixed, published test mnemonic,
 * so account[0] is the same address on every machine and the contract lands at
 * the same address for the same nonce. That is what makes this reproducible
 * without anybody holding a key: the mnemonic is a well-known development
 * constant, it is never written to this repository, and it controls nothing
 * outside a throwaway local chain.
 *
 * WHAT THIS DOES NOT DO
 * ---------------------
 * It does not deploy to a public network. There is no network entry for one in
 * hardhat.config.js, so `--network sepolia` fails with "network not defined"
 * rather than doing something expensive and irreversible.
 */
const fs = require('fs');
const path = require('path');
const hre = require('hardhat');

// Where the Express adapter looks. Under blockchain/ and gitignored: a
// deployment address is environment state, not source.
const OUT_DIR = path.join(__dirname, '..', 'deployments');

async function main() {
  const network = hre.network.name;
  if (network !== 'hardhat' && network !== 'localhost') {
    throw new Error(
      `deploy-local.js refuses to run against "${network}". Phase 4C is local-only.`
    );
  }

  const signers = await hre.ethers.getSigners();
  const [admin, provider] = signers;

  const Registry = await hre.ethers.getContractFactory('CertificateRegistry');
  const registry = await Registry.deploy(admin.address);
  await registry.waitForDeployment();
  const address = await registry.getAddress();

  // The development provider is registered here so the adapter has a working
  // issuer out of the box. On a real network this would be a deliberate
  // administrative act, not a deployment side effect.
  const tx = await registry.connect(admin).addProvider(provider.address);
  await tx.wait();

  // Post-quantum document attestations (Security Center). Signed by its own
  // development account so its nonce never collides with the certificate
  // registry's provider account.
  const registrar = signers[2];
  const Attestations = await hre.ethers.getContractFactory('DocumentAttestationRegistry');
  const attestations = await Attestations.deploy(admin.address);
  const deployReceipt = await attestations.deploymentTransaction().wait();
  const grant = await attestations.grantRole(await attestations.REGISTRAR_ROLE(), registrar.address);
  await grant.wait();
  const attestationArtifact = await hre.artifacts.readArtifact('DocumentAttestationRegistry');

  const artifact = await hre.artifacts.readArtifact('CertificateRegistry');
  const chainId = Number((await hre.ethers.provider.getNetwork()).chainId);

  const record = {
    network,
    chainId,
    address,
    deployedAt: new Date().toISOString(),
    // Indices into Hardhat's standard account list, NOT keys. The adapter
    // resolves them from the same well-known development mnemonic.
    adminAccountIndex: 0,
    providerAccountIndex: 1,
    adminAddress: admin.address,
    providerAddress: provider.address,
    abi: artifact.abi,
    attestation: {
      address: await attestations.getAddress(),
      deployedBlock: deployReceipt.blockNumber,
      registrarAccountIndex: 2,
      registrarAddress: registrar.address,
      abi: attestationArtifact.abi,
    },
  };

  const outFile = process.env.SECURECERTIFY_CHAIN_DEPLOYMENT || path.join(OUT_DIR, `${network}.json`);
  fs.mkdirSync(path.dirname(outFile), { recursive: true });
  fs.writeFileSync(outFile, `${JSON.stringify(record, null, 2)}\n`);

  console.log('CertificateRegistry deployed');
  console.log(`  network  : ${network} (chainId ${chainId})`);
  console.log(`  address  : ${address}`);
  console.log(`  admin    : ${admin.address}`);
  console.log(`  provider : ${provider.address}`);
  console.log('DocumentAttestationRegistry deployed');
  console.log(`  address  : ${record.attestation.address}`);
  console.log(`  registrar: ${registrar.address}`);
  console.log(`  written  : ${path.relative(process.cwd(), outFile)}`);
}

main().catch((err) => {
  console.error(err);
  process.exitCode = 1;
});
