# Guthwine - Sovereign Governance Layer for AI Agents

> The "Visa of Trust" for AI Agent Transactions

Guthwine is a production-grade authorization and governance layer for AI agents conducting financial transactions. It implements the critical missing piece in the agentic commerce ecosystem: **verifiable delegation chains, policy enforcement, and immutable audit trails**.

## 🎯 The Problem

As AI agents gain the ability to transact autonomously, a critical gap emerges:

- **Google's AP2** focuses on payment authorization but not agent identity
- **OpenAI's ACP** handles checkout but not delegation chains
- **Anthropic's MCP** is connectivity, not authorization

> "Agents can gather info, add to cart, populate checkout, but cannot safely or compliantly complete checkout using consumer's payment data." — Forrester

**Guthwine fills this gap** by providing the trust and verification layer that sits between AI agents and payment rails.

## 🏗️ Architecture

```
┌─────────────────────────────────────────────────────────────────┐
│                         AI Agent                                │
│                    (Claude, GPT, etc.)                          │
└─────────────────────────────┬───────────────────────────────────┘
                              │
                              ▼
┌─────────────────────────────────────────────────────────────────┐
│                      GUTHWINE MCP SERVER                        │
│  ┌─────────────┐  ┌─────────────┐  ┌─────────────────────────┐  │
│  │  Identity   │  │  Delegation │  │    Policy Engine        │  │
│  │  Service    │  │  Service    │  │  (JSON Logic + LLM)     │  │
│  │  (DIDs)     │  │  (JWTs)     │  │                         │  │
│  └─────────────┘  └─────────────┘  └─────────────────────────┘  │
│  ┌─────────────┐  ┌─────────────┐  ┌─────────────────────────┐  │
│  │   Vault     │  │   Ledger    │  │   Semantic Firewall     │  │
│  │  (AES-256)  │  │  (Merkle)   │  │   + Rate Limiter        │  │
│  └─────────────┘  └─────────────┘  └─────────────────────────┘  │
└─────────────────────────────┬───────────────────────────────────┘
                              │
                              ▼
┌─────────────────────────────────────────────────────────────────┐
│                     Payment Rails                               │
│              (Stripe, Coinbase, PayPal, etc.)                   │
└─────────────────────────────────────────────────────────────────┘
```

## ✨ Key Features

### 🔐 Agent Identity (DIDs)
- Decentralized Identifiers for AI agents (`did:guthwine:xxx`)
- Cryptographic key pairs for each agent
- Hierarchical ownership chains

### 🔗 Delegation Chains
- Recursive delegation with constraint inheritance
- Cryptographically-signed JWT tokens
- Automatic constraint merging (most restrictive wins)
- Real-time revocation

### 📜 Policy Engine
- JSON Logic rules for programmable constraints
- LLM-based semantic constraint evaluation
- Policy templates for common use cases
- Priority-based policy evaluation

### 🛑 Kill Switch
- Instant agent freeze capability
- Global system freeze for emergencies
- Automatic freeze on anomaly detection

### 📊 Immutable Audit Trail
- Merkle-tree linked entries
- Cryptographic signatures
- Tamper-evident verification
- Complete transaction history

### 🔥 Semantic Firewall
- LLM-based intent analysis
- Risk scoring (0-100)
- Blocked pattern detection
- Human approval routing

### ⏱️ Rate Limiting
- Sliding window rate limits
- Anomaly detection
- Flash crash prevention
- Per-agent spending controls

## 🚀 Quick Start

### Installation

```bash
# Clone the repository
git clone https://github.com/Oxford22/Agents.git
cd Agents/guthwine

# Install dependencies
pnpm install

# Generate Prisma client and create database
pnpm db:generate
pnpm db:push

# Run tests
pnpm test
```

### Running as MCP Server

```bash
# Start in MCP mode (default)
pnpm start

# Or explicitly
GUTHWINE_MODE=mcp pnpm start
```

### Running as HTTP API

```bash
# Start in HTTP mode
GUTHWINE_MODE=http PORT=3000 pnpm start
```

### Configuration

Set these environment variables:

```bash
# Required for production
GUTHWINE_MASTER_KEY=your-secure-master-key
GUTHWINE_JWT_SECRET=your-jwt-secret
GUTHWINE_SIGNING_KEY=your-signing-key

# Optional
OPENAI_API_KEY=your-openai-key  # For semantic checks
PORT=3000                        # HTTP server port
```

## 📖 MCP Tools

### `request_transaction_signature`
The core authorization function. Evaluates a transaction request against policies, delegation constraints, rate limits, and semantic checks.

```json
{
  "agent_did": "did:guthwine:abc123",
  "amount": 100,
  "currency": "USD",
  "merchant_id": "merchant_001",
  "reasoning_trace": "Purchasing office supplies for the team",
  "delegation_chain": ["jwt_token_1", "jwt_token_2"]
}
```

**Returns:**
- `ALLOW` + signed mandate JWT
- `DENY` + policy violations
- `PENDING_HUMAN_APPROVAL` + risk score
- `FROZEN` if agent/system is frozen

### `register_agent`
Register a new AI agent with a DID.

```json
{
  "name": "Shopping Assistant",
  "description": "Agent for e-commerce purchases",
  "owner_did": "did:guthwine:parent123"
}
```

### `issue_delegation`
Issue a delegation token to another agent.

```json
{
  "issuer_did": "did:guthwine:parent",
  "recipient_did": "did:guthwine:child",
  "max_amount": 500,
  "currency": "USD",
  "allowed_merchants": ["amazon", "walmart"],
  "semantic_constraints": "Only sustainable products",
  "expires_in_seconds": 3600
}
```

### `freeze_agent`
Emergency kill switch for an agent.

```json
{
  "agent_did": "did:guthwine:abc123",
  "reason": "Anomalous spending pattern detected"
}
```

### `add_policy`
Add a policy rule for an agent.

```json
{
  "agent_did": "did:guthwine:abc123",
  "name": "Max Amount $500",
  "rules": { "<=": [{ "var": "amount" }, 500] },
  "semantic_constraints": "Only business-related purchases"
}
```

### `get_audit_trail`
Retrieve the immutable audit log.

```json
{
  "agent_did": "did:guthwine:abc123",
  "start_time": "2024-01-01T00:00:00Z",
  "limit": 100
}
```

## 🔧 Policy Templates

```typescript
import { PolicyEngine } from 'guthwine';

// Maximum transaction amount
PolicyEngine.POLICY_TEMPLATES.maxAmount(500)

// Allowed currencies
PolicyEngine.POLICY_TEMPLATES.allowedCurrencies(['USD', 'EUR'])

// Business hours only (9 AM - 5 PM, Mon-Fri)
PolicyEngine.POLICY_TEMPLATES.businessHoursOnly()

// Block specific merchants
PolicyEngine.POLICY_TEMPLATES.blockedMerchants(['casino_xyz'])

// Combined constraints
PolicyEngine.POLICY_TEMPLATES.maxAmountWithCategories(1000, ['office', 'software'])
```

## 🔒 Security Model

### Encryption
- **Vault**: AES-256-GCM encryption for API keys and secrets
- **Delegation Tokens**: HS256 signed JWTs
- **Agent Keys**: Ed25519 key pairs

### Audit Trail Integrity
- Each entry includes hash of previous entry (Merkle chain)
- HMAC signatures on all entries
- Tamper detection via chain verification

### Rate Limiting
- Sliding window algorithm
- Configurable per-agent limits
- Automatic anomaly detection
- Flash crash prevention

## 📁 Project Structure

```
guthwine/
├── src/
│   ├── services/
│   │   ├── VaultService.ts      # Encrypted secret storage
│   │   ├── IdentityService.ts   # Agent DID management
│   │   ├── DelegationService.ts # Delegation token handling
│   │   ├── PolicyEngine.ts      # JSON Logic + LLM evaluation
│   │   ├── LedgerService.ts     # Merkle-linked audit log
│   │   ├── RateLimiter.ts       # Flash crash prevention
│   │   ├── SemanticFirewall.ts  # LLM-based risk assessment
│   │   └── GuthwineService.ts   # Main orchestration service
│   ├── types/
│   │   └── index.ts             # TypeScript type definitions
│   ├── mcp-server.ts            # MCP Server implementation
│   ├── http-server.ts           # REST API implementation
│   ├── index.ts                 # Main entry point
│   └── test.ts                  # Test suite
├── prisma/
│   └── schema.prisma            # Database schema
├── package.json
├── tsconfig.json
└── README.md
```

## 🗺️ Roadmap

### Phase 1: Core Infrastructure ✅
- [x] Agent identity (DIDs)
- [x] Delegation chains
- [x] Policy engine (JSON Logic)
- [x] Immutable audit log
- [x] MCP Server

### Phase 2: Production Features ✅
- [x] Semantic firewall (LLM-based)
- [x] Rate limiting
- [x] Flash crash prevention
- [x] HTTP API

### Phase 3: Ecosystem Integration (Planned)
- [ ] Stripe integration
- [ ] Coinbase x402 support
- [ ] Google AP2 mandate verification
- [ ] OpenAI ACP token validation

### Phase 4: Enterprise Features (Planned)
- [ ] Multi-tenant support
- [ ] SSO/SAML integration
- [ ] Compliance reporting (EU AI Act)
- [ ] Insurance integration (AIUC)

## 📜 License

MIT License - see [LICENSE](LICENSE) for details.

## 🤝 Contributing

Contributions are welcome! Please read our contributing guidelines before submitting PRs.

## 📚 References

- [W3C AI Agent Protocol Community Group](https://www.w3.org/community/ai-agent-protocol/)
- [OWASP Agent Name Service](https://owasp.org/www-project-agent-name-service/)
- [Google Agent Payments Protocol (AP2)](https://developers.google.com/commerce/agent-payments)
- [OpenAI Agentic Commerce Protocol (ACP)](https://platform.openai.com/docs/guides/agentic-commerce)
- [Anthropic Model Context Protocol (MCP)](https://modelcontextprotocol.io/)

---

**Guthwine**: The compliance officer that lives inside the code.
