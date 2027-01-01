package mail

import "text/template"

// Dovecot 2.3 (Debian 12, Ubuntu 24.04).
var dovecot23 = template.Must(template.New("d23").Parse(`# Verwaltet von hAI.SERV – Änderungen werden überschrieben.
protocols = imap pop3 lmtp sieve
listen = *, ::
mail_location = maildir:/var/vmail/%d/%n/Maildir
mail_uid = {{.UID}}
mail_gid = {{.GID}}
first_valid_uid = {{.UID}}
last_valid_uid = {{.UID}}
mail_privileged_group = mail
disable_plaintext_auth = yes
auth_mechanisms = plain login
auth_username_format = %Lu
ssl = required
ssl_cert = <{{.Cert}}
ssl_key = <{{.Key}}
ssl_min_protocol = TLSv1.2
{{if .DH}}ssl_dh = <{{.DH}}
{{end}}
passdb {
  driver = passwd-file
  args = scheme=BLF-CRYPT {{.Users}}
}
userdb {
  driver = passwd-file
  args = {{.Users}}
  default_fields = uid={{.UID}} gid={{.GID}} home=/var/vmail/%d/%n
}

namespace inbox {
  inbox = yes
  separator = /
  mailbox Drafts {
    special_use = \Drafts
    auto = subscribe
  }
  mailbox Sent {
    special_use = \Sent
    auto = subscribe
  }
  mailbox Junk {
    special_use = \Junk
    auto = subscribe
  }
  mailbox Trash {
    special_use = \Trash
    auto = subscribe
  }
}

mail_plugins = $mail_plugins quota
protocol imap {
  mail_plugins = $mail_plugins imap_quota
}
protocol lmtp {
  mail_plugins = $mail_plugins sieve
  postmaster_address = postmaster@{{.Hostname}}
}
plugin {
  quota = maildir:User quota
  quota_exceeded_message = Postfach ist voll.
  sieve = file:~/sieve;active=~/.dovecot.sieve
}

service lmtp {
  unix_listener /var/spool/postfix/private/dovecot-lmtp {
    mode = 0600
    user = postfix
    group = postfix
  }
}
service auth {
  unix_listener /var/spool/postfix/private/auth {
    mode = 0660
    user = postfix
    group = postfix
  }
}
service managesieve-login {
  inet_listener sieve {
    port = 4190
  }
}
log_path = syslog
`))

// Dovecot 2.4 (Debian 13).
var dovecot24 = template.Must(template.New("d24").Parse(`dovecot_config_version = 2.4.0
dovecot_storage_version = 2.4.0
# Verwaltet von hAI.SERV – Änderungen werden überschrieben.
protocols = imap pop3 lmtp sieve
listen = *, ::
mail_driver = maildir
mail_home = /var/vmail/%{user | domain}/%{user | username}
mail_path = ~/Maildir
mail_uid = {{.UID}}
mail_gid = {{.GID}}
first_valid_uid = {{.UID}}
last_valid_uid = {{.UID}}
mail_privileged_group = mail
auth_allow_cleartext = no
auth_mechanisms = plain login
auth_username_format = %{user | lower}
ssl = required
ssl_server_cert_file = {{.Cert}}
ssl_server_key_file = {{.Key}}
ssl_min_protocol = TLSv1.2

passdb passwd-file {
  passwd_file_path = {{.Users}}
}
userdb passwd-file {
  passwd_file_path = {{.Users}}
  fields {
    uid:default = {{.UID}}
    gid:default = {{.GID}}
    home:default = /var/vmail/%{user | domain}/%{user | username}
  }
}

namespace inbox {
  inbox = yes
  separator = /
  mailbox Drafts {
    special_use = \Drafts
    auto = subscribe
  }
  mailbox Sent {
    special_use = \Sent
    auto = subscribe
  }
  mailbox Junk {
    special_use = \Junk
    auto = subscribe
  }
  mailbox Trash {
    special_use = \Trash
    auto = subscribe
  }
}

mail_plugins {
  quota = yes
}
protocol imap {
  mail_plugins {
    imap_quota = yes
  }
}
protocol lmtp {
  mail_plugins {
    sieve = yes
  }
  postmaster_address = postmaster@{{.Hostname}}
}
quota "User quota" {
  driver = count
}
quota_exceeded_message = Postfach ist voll.

sieve_script personal {
  driver = file
  path = ~/sieve
  active_path = ~/.dovecot.sieve
}

service lmtp {
  unix_listener /var/spool/postfix/private/dovecot-lmtp {
    mode = 0600
    user = postfix
    group = postfix
  }
}
service auth {
  unix_listener /var/spool/postfix/private/auth {
    mode = 0660
    user = postfix
    group = postfix
  }
}
service managesieve-login {
  inet_listener sieve {
    port = 4190
  }
}
log_path = syslog
`))

const dkimConf = `# Verwaltet von hAI.SERV – Änderungen werden überschrieben.
enabled = true;
path = "/var/lib/rspamd/dkim/$domain.$selector.key";
selector = "hserv";
allow_username_mismatch = true;
use_domain = "header";
sign_authenticated = true;
sign_local = true;
`

const milterHeaders = `# Verwaltet von hAI.SERV
use = ["x-spamd-bar", "x-spam-level", "authentication-results"];
`
