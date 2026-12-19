// Package corefoundation binds the CoreFoundation types and functions the
// keychain package uses. They are loaded at runtime with purego, or with cgo
// binding pragmas when built with GOEXPERIMENT=cgobindings and cgo enabled.
package corefoundation
