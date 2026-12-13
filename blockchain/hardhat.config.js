require('@nomicfoundation/hardhat-toolbox');

// Hardhat Network only. There is deliberately no `sepolia` entry, no RPC URL
// and no `accounts` key anywhere in this file: Phase 4B is local-only, and a
// config that cannot name a public network cannot accidentally deploy to one.
// Adding a testnet later means adding a network here AND supplying a key
// through the environment - two visible acts, not one forgotten flag.
module.exports = {
  solidity: {
    version: '0.8.24',
    settings: {
      optimizer: { enabled: true, runs: 200 },
    },
  },
  networks: {
    hardhat: {
      // In-process chain: instant mining, funded test accounts, no daemon.
      chainId: 31337,
    },
    localhost: {
      // Loopback only; the port is overridable so tests can run their own node.
      url: `http://127.0.0.1:${process.env.HARDHAT_LOCAL_PORT || 8545}`,
    },
  },
  paths: {
    sources: './contracts',
    tests: './test',
    cache: './cache',
    artifacts: './artifacts',
  },
};
