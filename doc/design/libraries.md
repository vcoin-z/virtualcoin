# Libraries

| Name                     | Description |
|--------------------------|-------------|
| *libvirtualcoin_cli*         | RPC client functionality used by *virtualcoin-cli* executable |
| *libvirtualcoin_common*      | Home for common functionality shared by different executables and libraries. Similar to *libvirtualcoin_util*, but higher-level (see [Dependencies](#dependencies)). |
| *libvirtualcoin_consensus*   | Consensus functionality used by *libvirtualcoin_node* and *libvirtualcoin_wallet*. |
| *libvirtualcoin_crypto*      | Hardware-optimized functions for data encryption, hashing, message authentication, and key derivation. |
| *libvirtualcoin_kernel*      | Consensus engine and support library used for validation by *libvirtualcoin_node*. |
| *libvirtualcoinqt*           | GUI functionality used by *virtualcoin-qt* and *virtualcoin-gui* executables. |
| *libvirtualcoin_ipc*         | IPC functionality used by *virtualcoin-node* and *virtualcoin-gui* executables to communicate when [`-DENABLE_IPC=ON`](multiprocess.md) is used. |
| *libvirtualcoin_node*        | P2P and RPC server functionality used by *virtualcoind* and *virtualcoin-qt* executables. |
| *libvirtualcoin_util*        | Home for common functionality shared by different executables and libraries. Similar to *libvirtualcoin_common*, but lower-level (see [Dependencies](#dependencies)). |
| *libvirtualcoin_wallet*      | Wallet functionality used by *virtualcoind* and *virtualcoin-wallet* executables. |
| *libvirtualcoin_wallet_tool* | Lower-level wallet functionality used by *virtualcoin-wallet* executable. |
| *libvirtualcoin_zmq*         | [ZeroMQ](../zmq.md) functionality used by *virtualcoind* and *virtualcoin-qt* executables. |

## Conventions

- Most libraries are internal libraries and have APIs which are completely unstable! There are few or no restrictions on backwards compatibility or rules about external dependencies. An exception is *libvirtualcoin_kernel*, which, at some future point, will have a documented external interface.

- Generally each library should have a corresponding source directory and namespace. Source code organization is a work in progress, so it is true that some namespaces are applied inconsistently, and if you look at [`add_library(virtualcoin_* ...)`](../../src/CMakeLists.txt) lists you can see that many libraries pull in files from outside their source directory. But when working with libraries, it is good to follow a consistent pattern like:

  - *libvirtualcoin_node* code lives in `src/node/` in the `node::` namespace
  - *libvirtualcoin_wallet* code lives in `src/wallet/` in the `wallet::` namespace
  - *libvirtualcoin_ipc* code lives in `src/ipc/` in the `ipc::` namespace
  - *libvirtualcoin_util* code lives in `src/util/` in the `util::` namespace
  - *libvirtualcoin_consensus* code lives in `src/consensus/` in the `Consensus::` namespace

## Dependencies

- Libraries should minimize what other libraries they depend on, and only reference symbols following the arrows shown in the dependency graph below:

<table><tr><td>

```mermaid

%%{ init : { "flowchart" : { "curve" : "basis" }}}%%

graph TD;

virtualcoin-cli[virtualcoin-cli]-->libvirtualcoin_cli;

virtualcoind[virtualcoind]-->libvirtualcoin_node;
virtualcoind[virtualcoind]-->libvirtualcoin_wallet;

virtualcoin-qt[virtualcoin-qt]-->libvirtualcoin_node;
virtualcoin-qt[virtualcoin-qt]-->libvirtualcoinqt;
virtualcoin-qt[virtualcoin-qt]-->libvirtualcoin_wallet;

virtualcoin-wallet[virtualcoin-wallet]-->libvirtualcoin_wallet;
virtualcoin-wallet[virtualcoin-wallet]-->libvirtualcoin_wallet_tool;

libvirtualcoin_cli-->libvirtualcoin_util;
libvirtualcoin_cli-->libvirtualcoin_common;

libvirtualcoin_consensus-->libvirtualcoin_crypto;

libvirtualcoin_common-->libvirtualcoin_consensus;
libvirtualcoin_common-->libvirtualcoin_crypto;
libvirtualcoin_common-->libvirtualcoin_util;

libvirtualcoin_kernel-->libvirtualcoin_consensus;
libvirtualcoin_kernel-->libvirtualcoin_crypto;
libvirtualcoin_kernel-->libvirtualcoin_util;

libvirtualcoin_node-->libvirtualcoin_consensus;
libvirtualcoin_node-->libvirtualcoin_crypto;
libvirtualcoin_node-->libvirtualcoin_kernel;
libvirtualcoin_node-->libvirtualcoin_common;
libvirtualcoin_node-->libvirtualcoin_util;

libvirtualcoinqt-->libvirtualcoin_common;
libvirtualcoinqt-->libvirtualcoin_util;

libvirtualcoin_util-->libvirtualcoin_crypto;

libvirtualcoin_wallet-->libvirtualcoin_common;
libvirtualcoin_wallet-->libvirtualcoin_crypto;
libvirtualcoin_wallet-->libvirtualcoin_util;

libvirtualcoin_wallet_tool-->libvirtualcoin_wallet;
libvirtualcoin_wallet_tool-->libvirtualcoin_util;

classDef bold stroke-width:2px, font-weight:bold, font-size: smaller;
class virtualcoin-qt,virtualcoind,virtualcoin-cli,virtualcoin-wallet bold
```
</td></tr><tr><td>

**Dependency graph**. Arrows show linker symbol dependencies. *Crypto* lib depends on nothing. *Util* lib is depended on by everything. *Kernel* lib depends only on consensus, crypto, and util.

</td></tr></table>

- The graph shows what _linker symbols_ (functions and variables) from each library other libraries can call and reference directly, but it is not a call graph. For example, there is no arrow connecting *libvirtualcoin_wallet* and *libvirtualcoin_node* libraries, because these libraries are intended to be modular and not depend on each other's internal implementation details. But wallet code is still able to call node code indirectly through the `interfaces::Chain` abstract class in [`interfaces/chain.h`](../../src/interfaces/chain.h) and node code calls wallet code through the `interfaces::ChainClient` and `interfaces::Chain::Notifications` abstract classes in the same file. In general, defining abstract classes in [`src/interfaces/`](../../src/interfaces/) can be a convenient way of avoiding unwanted direct dependencies or circular dependencies between libraries.

- *libvirtualcoin_crypto* should be a standalone dependency that any library can depend on, and it should not depend on any other libraries itself.

- *libvirtualcoin_consensus* should only depend on *libvirtualcoin_crypto*, and all other libraries besides *libvirtualcoin_crypto* should be allowed to depend on it.

- *libvirtualcoin_util* should be a standalone dependency that any library can depend on, and it should not depend on other libraries except *libvirtualcoin_crypto*. It provides basic utilities that fill in gaps in the C++ standard library and provide lightweight abstractions over platform-specific features. Since the util library is distributed with the kernel and is usable by kernel applications, it shouldn't contain functions that external code shouldn't call, like higher level code targeted at the node or wallet. (*libvirtualcoin_common* is a better place for higher level code, or code that is meant to be used by internal applications only.)

- *libvirtualcoin_common* is a home for miscellaneous shared code used by different VirtualCoin Core applications. It should not depend on anything other than *libvirtualcoin_util*, *libvirtualcoin_consensus*, and *libvirtualcoin_crypto*.

- *libvirtualcoin_kernel* should only depend on *libvirtualcoin_util*, *libvirtualcoin_consensus*, and *libvirtualcoin_crypto*.

- The only thing that should depend on *libvirtualcoin_kernel* internally should be *libvirtualcoin_node*. GUI and wallet libraries *libvirtualcoinqt* and *libvirtualcoin_wallet* in particular should not depend on *libvirtualcoin_kernel* and the unneeded functionality it would pull in, like block validation. To the extent that GUI and wallet code need scripting and signing functionality, they should be able to get it from *libvirtualcoin_consensus*, *libvirtualcoin_common*, *libvirtualcoin_crypto*, and *libvirtualcoin_util*, instead of *libvirtualcoin_kernel*.

- GUI, node, and wallet code internal implementations should all be independent of each other, and the *libvirtualcoinqt*, *libvirtualcoin_node*, *libvirtualcoin_wallet* libraries should never reference each other's symbols. They should only call each other through [`src/interfaces/`](../../src/interfaces/) abstract interfaces.

## Work in progress

- Validation code is moving from *libvirtualcoin_node* to *libvirtualcoin_kernel*
