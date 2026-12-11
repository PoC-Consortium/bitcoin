// Copyright (c) 2025 The Proof of Capacity Consortium
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <pocx/rpc/assignments.h>
#include <rpc/server.h>
#include <rpc/util.h>
#include <rpc/server_util.h>
#include <validation.h>
#include <key_io.h>
#include <coins.h>
#include <pocx/assignments/assignment_state.h>
#include <pocx/assignments/opcodes.h>
#include <txmempool.h>
#include <uint256.h>
#include <node/context.h>

#include <algorithm>
#include <array>
#include <optional>
#include <string>

namespace pocx {
namespace rpc {

static std::string EncodeKeyHash(const std::array<uint8_t, 20>& hash)
{
    uint160 keyhash;
    std::copy(hash.begin(), hash.end(), keyhash.begin());
    return EncodeDestination(WitnessV0KeyHash(keyhash));
}

// The unconfirmed assignment or revocation for a plot, if the mempool holds
// one. Mempool acceptance admits one assignment and one revocation per plot
// (assignment-conflict / revocation-conflict) and they need different plot
// states, so there is normally at most one; the first found is reported.
static std::optional<UniValue> PendingPlotOperation(const CTxMemPool& mempool, const std::array<uint8_t, 20>& plot)
{
    LOCK(mempool.cs);
    for (const CTxMemPoolEntry& entry : mempool.entryAll()) {
        const CTransaction& tx = entry.GetTx();
        for (const CTxOut& output : tx.vout) {
            if (pocx::assignments::IsAssignmentOpReturn(output)) {
                const auto parsed = pocx::assignments::ParseAssignmentOpReturn(output);
                if (!parsed || parsed->first != plot) continue;
                UniValue pending(UniValue::VOBJ);
                pending.pushKV("type", "assignment");
                pending.pushKV("txid", tx.GetHash().ToString());
                pending.pushKV("forging_address", EncodeKeyHash(parsed->second));
                return pending;
            }
            if (pocx::assignments::IsRevocationOpReturn(output)) {
                const auto parsed = pocx::assignments::ParseRevocationOpReturn(output);
                if (!parsed || *parsed != plot) continue;
                UniValue pending(UniValue::VOBJ);
                pending.pushKV("type", "revocation");
                pending.pushKV("txid", tx.GetHash().ToString());
                return pending;
            }
        }
    }
    return std::nullopt;
}

//
// Node-Category RPC Commands (no wallet required)
//

static RPCHelpMan get_assignment()
{
    return RPCHelpMan{"get_assignment",
        "Get assignment details for a specific plot address\n"
        "Returns the current assignment status and details for a plot address.\n"
        "The status is the confirmed one. An assignment or revocation for the plot that is\n"
        "still in the mempool is reported as \"pending\" when no height is given.\n",
        {
            {"plot_address", RPCArg::Type::STR, RPCArg::Optional::NO, "The plot address to query (P2WPKH bech32)"},
            {"height", RPCArg::Type::NUM, RPCArg::Optional::OMITTED, "Block height to check (default: current tip)"},
        },
        RPCResult{
            RPCResult::Type::OBJ, "", "",
            {
                {RPCResult::Type::STR, "plot_address", "The plot address"},
                {RPCResult::Type::NUM, "height", "Block height checked"},
                {RPCResult::Type::BOOL, "has_assignment", "Whether plot has an active assignment"},
                {RPCResult::Type::STR, "state", "Assignment state (UNASSIGNED/ASSIGNING/ASSIGNED/REVOKING/REVOKED)"},
                {RPCResult::Type::STR, "forging_address", "Address assigned to forge (empty string if none)"},
                {RPCResult::Type::STR_HEX, "assignment_txid", /*optional=*/true, "Transaction that created the assignment (only if has_assignment)"},
                {RPCResult::Type::NUM, "assignment_height", /*optional=*/true, "Block height when assignment was created (only if has_assignment)"},
                {RPCResult::Type::NUM, "activation_height", /*optional=*/true, "Block height when assignment became active (only if has_assignment)"},
                {RPCResult::Type::BOOL, "revoked", /*optional=*/true, "Whether the assignment has been revoked (only if has_assignment)"},
                {RPCResult::Type::STR_HEX, "revocation_txid", /*optional=*/true, "Transaction that revoked the assignment (only if revoked)"},
                {RPCResult::Type::NUM, "revocation_height", /*optional=*/true, "Block height when revocation was recorded (only if revoked)"},
                {RPCResult::Type::NUM, "revocation_effective_height", /*optional=*/true, "Block height when revocation becomes effective (only if revoked)"},
                {RPCResult::Type::OBJ, "pending", /*optional=*/true, "Unconfirmed assignment or revocation for the plot in the mempool (only without the height argument)",
                    {
                        {RPCResult::Type::STR, "type", "\"assignment\" or \"revocation\""},
                        {RPCResult::Type::STR_HEX, "txid", "The unconfirmed transaction"},
                        {RPCResult::Type::STR, "forging_address", /*optional=*/true, "Address the plot is being assigned to (only for type \"assignment\")"},
                    }},
            }
        },
        RPCExamples{
            HelpExampleCli("get_assignment", "\"pocx1qplot...\"")
            + HelpExampleCli("get_assignment", "\"pocx1qplot...\" 800000")
            + HelpExampleRpc("get_assignment", "\"pocx1qplot...\"")
        },
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue
        {
            std::string plot_address = request.params[0].get_str();

            // Parse plot address
            CTxDestination plot_dest = DecodeDestination(plot_address);
            if (!IsValidDestination(plot_dest)) {
                throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, "Invalid plot address");
            }

            const WitnessV0KeyHash* plot_keyhash = std::get_if<WitnessV0KeyHash>(&plot_dest);
            if (!plot_keyhash) {
                throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, "Plot address must be P2WPKH (bech32)");
            }

            std::array<uint8_t, 20> plot_array;
            std::copy(plot_keyhash->begin(), plot_keyhash->end(), plot_array.begin());

            // Get assignment from chainstate
            LOCK(cs_main);
            CCoinsViewCache& view = EnsureAnyChainman(request.context).ActiveChainstate().CoinsTip();

            // Use provided height or default to current tip
            int height = request.params[1].isNull()
                ? EnsureAnyChainman(request.context).ActiveChainstate().m_chain.Height()
                : request.params[1].getInt<int>();

            auto assignment = view.GetForgingAssignment(plot_array, height);

            UniValue result(UniValue::VOBJ);
            result.pushKV("plot_address", plot_address);
            result.pushKV("height", height);

            if (assignment.has_value()) {
                result.pushKV("has_assignment", true);

                ForgingState currentState = assignment->GetStateAtHeight(height);
                std::string state_str;
                switch (currentState) {
                    case ForgingState::UNASSIGNED: state_str = "UNASSIGNED"; break;
                    case ForgingState::ASSIGNING: state_str = "ASSIGNING"; break;
                    case ForgingState::ASSIGNED: state_str = "ASSIGNED"; break;
                    case ForgingState::REVOKING: state_str = "REVOKING"; break;
                    case ForgingState::REVOKED: state_str = "REVOKED"; break;
                    default: state_str = "UNKNOWN"; break;
                }
                result.pushKV("state", state_str);

                result.pushKV("forging_address", EncodeKeyHash(assignment->forgingAddress));

                result.pushKV("assignment_txid", assignment->assignment_txid.ToString());
                result.pushKV("assignment_height", assignment->assignment_height);
                result.pushKV("activation_height", assignment->assignment_effective_height);

                if (assignment->revoked) {
                    result.pushKV("revoked", true);
                    result.pushKV("revocation_txid", assignment->revocation_txid.ToString());
                    result.pushKV("revocation_height", assignment->revocation_height);
                    result.pushKV("revocation_effective_height", assignment->revocation_effective_height);
                } else {
                    result.pushKV("revoked", false);
                }
            } else {
                result.pushKV("has_assignment", false);
                result.pushKV("state", "UNASSIGNED");
                result.pushKV("forging_address", "");
            }

            if (request.params[1].isNull()) {
                if (auto pending = PendingPlotOperation(EnsureAnyMemPool(request.context), plot_array)) {
                    result.pushKV("pending", std::move(*pending));
                }
            }

            return result;
        },
    };
}

//
// Command Registration
//

static const CRPCCommand commands[] = {
    // Node commands (mining category - no wallet required)
    {"mining", &get_assignment},
};

std::span<const CRPCCommand> GetAssignmentsNodeRPCCommands()
{
    return commands;
}

} // namespace rpc
} // namespace pocx

