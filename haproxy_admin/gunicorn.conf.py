"""gunicorn settings for haproxy-admin (loaded with --config by the systemd unit).

Only settings that are not available as command-line flags on every supported gunicorn version
belong here: gunicorn ignores unknown names in a config file, but rejects unknown CLI flags.
"""

# gunicorn >= 25 opens a control socket (gunicorn.ctl) in the working directory, which the
# unprivileged service user cannot write. Not needed: single worker, managed by systemd.
control_socket_disable = True
