// Package content is the read-only boundary between the service and the
// content it serves: the preference file, profiles, resources, rules,
// snippets and base templates. Callers address a file by its Key through a
// Source, and nothing in the package reads content from disk at request time.
//
// A Key is a slash-separated path relative to the logical content root. The
// empty Key is the root itself and names no file.
//
// # Container format
//
// Pack writes one file in two parts. The first line is plaintext and helps a
// human debugging a deployment. Open discards it and trusts nothing in it.
//
//	# subconvergo-content v1 recipient=<fingerprint> tree=<hex>
//
// Each fingerprint is the lowercase hex SHA-256 of one recipient's text form,
// listed in pack order and separated by commas. tree is the lowercase hex
// tree hash.
// The rest of the file is an age ciphertext of an uncompressed tar stream.
// The first tar entry is manifest.json, the JSON encoding of Manifest. The
// other entries are the content files in ascending name order, all type
// regular with mode 0644 and zero uid, gid and mtime. manifest.json is never
// a content entry.
//
// The tree hash is the SHA-256 of the manifest entries in ascending name
// order, each encoded as the big-endian uint32 byte length of its name, the
// name, and the entry's 32-byte SHA-256.
//
// # Integrity
//
// age authenticates its header and every 64 KiB chunk of the payload, but
// age.Decrypt verifies the header alone. A truncated or tampered payload
// fails only when the stream is read to EOF, so Open reads the whole payload
// through an io.LimitReader before it parses anything. A container that
// fails anywhere on the way yields an error and a nil Snapshot.
package content
