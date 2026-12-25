# D77. A workflow publishes the release of a tag

Status: Decided.

A maintainer made each release on GitHub by hand, after the tag. Now
`.github/workflows/release.yml` makes it when a tag of the root module is
pushed.

1. The tag has a message, and the message is the notes of the release. The
   workflow fails for a tag without one.
2. The title of the release is the name of the tag.
3. The workflow starts for `v*` only. A tag of `compress/xz` or
   `compress/zstd` makes no release.
4. The workflow is the only one that can write to the repository. It uses
   the token that GitHub gives to the job, and no other secret.
5. D57 stays: CI passes on the commit before the tag. The workflow does not
   check it.

The workflow must be in the commit of the tag. A maintainer can also start it
by hand, with the name of a tag that exists.
