//go:build !demo

package trustroot

// DemoBuild is false in every verifier that is shipped: a mock root is refused (TRUST_ROOT_MOCK, A2 §10.1).
const DemoBuild = false
