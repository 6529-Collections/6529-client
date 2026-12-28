// Core uses openmls_memory_storage. Never silently substitute a provider.
compile_error!("OpenMLS SQLite storage is disabled. Remove the build guard and review SQLite versions before enabling this provider.");
