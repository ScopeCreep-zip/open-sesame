//! Semantic remote identity in remote spelling.
//!
//! A `RemoteIdentity` is host + namespace + repository as the forge
//! spells them. Transport, port, username, and URL rendering do not
//! affect identity; port is an endpoint concern, not a provenance
//! concern, and `RemoteEndpoint` renders every URL. Namespace and
//! repository compare exactly, because case-sensitive servers treat
//! `Repo` and `repo` as different repositories. Whether two remotes
//! occupy the same workspace directory is a placement question: compare
//! `WorkspaceCoordinate::from_remote_repository` of each.

use std::fmt;

use crate::v1::{GitHost, NamespacePath, RepositoryName};

/// The identity of a git remote repository.
///
/// Equality compares host (case-insensitive for FQDNs, canonical for
/// IPs), namespace, and repository name (exact spelling). Two
/// `RemoteIdentity` values for the same spelling via HTTPS and SSH are
/// equal.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct RemoteIdentity {
    host: GitHost,
    namespace: NamespacePath,
    repository: RepositoryName,
}

impl RemoteIdentity {
    /// Construct a remote identity from validated components.
    #[must_use]
    pub fn new(host: GitHost, namespace: NamespacePath, repository: RepositoryName) -> Self {
        Self {
            host,
            namespace,
            repository,
        }
    }

    /// The server host.
    #[must_use]
    pub fn host(&self) -> &GitHost {
        &self.host
    }

    /// The namespace path between server and repository.
    #[must_use]
    pub fn namespace(&self) -> &NamespacePath {
        &self.namespace
    }

    /// The repository name.
    #[must_use]
    pub fn repository(&self) -> &RepositoryName {
        &self.repository
    }
}

impl fmt::Display for RemoteIdentity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}/{}", self.host, self.namespace, self.repository)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn equality_ignores_case() {
        let a = RemoteIdentity::new(
            GitHost::new("GitHub.COM").unwrap(),
            NamespacePath::new("org").unwrap(),
            RepositoryName::new("repo.git").unwrap(),
        );
        let b = RemoteIdentity::new(
            GitHost::new("github.com").unwrap(),
            NamespacePath::new("org").unwrap(),
            RepositoryName::new("repo").unwrap(),
        );
        assert_eq!(a, b);
    }

    #[test]
    fn an_identity_is_displayed_in_the_forge_spelling() {
        let identity = RemoteIdentity::new(
            GitHost::new("github.com").unwrap(),
            NamespacePath::new("Org").unwrap(),
            RepositoryName::from_spelling("Repo.git").unwrap(),
        );
        assert_eq!(identity.to_string(), "github.com/Org/Repo.git");
    }
}
