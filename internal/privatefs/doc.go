// Package privatefs holds the few file operations that private key files need,
// so that every place that keeps a private key on this computer does it the same
// way: a folder only its owner can open, files written whole or not at all and
// never over another file, flushed together with the folder they are in, and read
// back only if they are plain files of the expected size.
//
// It does no cryptography and holds no key: callers pass the bytes.
package privatefs
