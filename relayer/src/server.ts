import http from "node:http";
import {
  FeeBumpTransaction,
  Keypair,
  Networks,
  Transaction,
  TransactionBuilder,
  rpc,
} from "@stellar/stellar-sdk";

const PORT = Number(process.env.PORT || 8787);
const RPC_URL = process.env.SOROBAN_RPC_URL || "https://soroban-testnet.stellar.org";
const NETWORK_PASSPHRASE = process.env.STELLAR_NETWORK_PASSPHRASE || Networks.TESTNET;
const MAX_FEE_STROOPS = Number(process.env.MAX_FEE_STROOPS || "1000000");

const server = new rpc.Server(RPC_URL);

function sendJson(res: http.ServerResponse, status: number, body: unknown) {
  res.writeHead(status, { "Content-Type": "application/json" });
  res.end(JSON.stringify(body));
}

const httpServer = http.createServer(async (req, res) => {
  if (req.method === "GET" && req.url === "/health") {
    return sendJson(res, 200, { ok: true, rpcUrl: RPC_URL });
  }

  if (req.method === "POST" && req.url === "/relay") {
    const sponsorSecret = process.env.SPONSOR_SECRET;
    if (!sponsorSecret) {
      return sendJson(res, 500, { error: "SPONSOR_SECRET not configured." });
    }

    let raw = "";
    for await (const chunk of req) raw += chunk;

    try {
      const { txXdr } = JSON.parse(raw) as { txXdr?: string };
      if (!txXdr) return sendJson(res, 400, { error: "Missing txXdr." });

      const innerTx = TransactionBuilder.fromXDR(txXdr, NETWORK_PASSPHRASE);
      if (!(innerTx instanceof Transaction)) {
        return sendJson(res, 400, { error: "Inner transaction must be a regular Transaction." });
      }

      const sponsor = Keypair.fromSecret(sponsorSecret);
      const feeBump: FeeBumpTransaction = TransactionBuilder.buildFeeBumpTransaction(
        sponsor,
        String(MAX_FEE_STROOPS),
        innerTx,
        NETWORK_PASSPHRASE
      );
      feeBump.sign(sponsor);

      const result = await server.sendTransaction(feeBump);
      return sendJson(res, 200, { hash: result.hash, status: result.status });
    } catch (err) {
      return sendJson(res, 400, {
        error: err instanceof Error ? err.message : "Relay failed.",
      });
    }
  }

  sendJson(res, 404, { error: "Not found" });
});

httpServer.listen(PORT, () => {
  console.log(`SoroPass fee-bump relayer listening on :${PORT}`);
});
