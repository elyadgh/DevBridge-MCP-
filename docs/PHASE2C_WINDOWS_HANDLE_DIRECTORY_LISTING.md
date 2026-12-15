# Windows handle-relative directory listing

## Scope

This change routes the Windows list_directory implementation through the existing
read-only handle-relative workspace resolver. It does not add file mutation, approval
consumption, process execution, or remote transport.

## Enumeration flow

1. Open the configured workspace root using the existing drive-root-to-workspace
   handle chain, restricted to a local fixed NTFS volume.
2. Request FILE_LIST_DIRECTORY access only for this listing operation. The
   text-reading path keeps its narrower existing access mask.
3. Descend each requested directory component relative to the currently held parent
   HANDLE. Reparse points and cross-volume components are rejected by the resolver.
4. Enumerate names using NtQueryDirectoryFile with FileNamesInformation on the
   held directory HANDLE.
5. Open each returned child relative to that same parent HANDLE using
   FILE_OPEN_REPARSE_POINT; classify it from handle-derived attribute and standard
   information. Reparse points are reported as blocked_link, directories as
   directory, regular non-device files as file, and inaccessible or unsupported
   entries as unavailable or unsupported.
6. Sort the bounded result and preserve the existing 200-entry response limit.

No child path is reconstructed from a directory entry name and passed to a path-based
stat/open API in the Windows implementation.

## Security boundary and limitations

- This is a read-only Windows implementation for the supported local fixed NTFS
  profile. Unsupported volume profiles fail closed.
- Directory enumeration and child classification are anchored to held handles, which
  removes the prior path-based stat / os.scandir race from the Windows listing path.
- The configured volume profile is still inspected before handle-chain acquisition;
  the chain itself verifies volume identity as it walks components.
- A hostile local kernel component, filesystem filter, storage fault, or every possible
  NTFS concurrency behavior is not covered by this implementation's proof.
- The portable non-Windows listing implementation remains descriptor/path based and
  must not be described as providing the Windows handle-relative guarantee.
- This does not make the whole application production hardened. Randomized race stress,
  hard-link topology races, and interactive Windows desktop approval UI smoke testing
  remain separate outstanding gates.
- No mutation tool may be enabled based on this work.

## Validation

The Windows-only integration tests exercise root and nested listings, file/directory
classification, reparse-point blocking, and the 200-entry truncation boundary.
Portable parser tests validate the native variable-length directory record decoder.
CI results must be recorded from the actual PR run before merge.
