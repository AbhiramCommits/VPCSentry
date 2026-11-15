# The EC2 instance runs the same weak workload as the Docker target: nginx
# with legacy TLS on 8443 and an unauthenticated admin API on 8080. The
# Docker target is used for the live assessment; this resource is the real
# AWS equivalent.
resource "aws_instance" "weak_target" {
  ami                         = data.aws_ami.al2023.id
  instance_type               = var.instance_type
  subnet_id                   = aws_subnet.public.id
  vpc_security_group_ids      = [aws_security_group.weak_target.id]
  associate_public_ip_address = true
  key_name                    = var.key_name != "" ? var.key_name : null

  metadata_options {
    http_tokens = "required"
  }

  user_data = <<-EOF
    #!/bin/bash
    set -euxo pipefail
    dnf install -y nginx openssl python3
    mkdir -p /etc/nginx/certs
    openssl req -x509 -newkey rsa:2048 -sha256 -days 3650 -nodes \
      -keyout /etc/nginx/certs/lab.key -out /etc/nginx/certs/lab.crt \
      -subj "/C=US/ST=Lab/O=VPCSentry/CN=vpcsentry-lab.local"

    cat >/etc/nginx/conf.d/weak.conf <<'NGINX'
    server {
        listen 8443 ssl;
        ssl_certificate     /etc/nginx/certs/lab.crt;
        ssl_certificate_key /etc/nginx/certs/lab.key;
        # INTENTIONAL: legacy protocols and RC4/3DES cipher suites.
        ssl_protocols TLSv1 TLSv1.1 TLSv1.2;
        ssl_ciphers 'RC4-SHA:DES-CBC3-SHA:AES128-SHA:AES256-SHA:@SECLEVEL=0';
        ssl_prefer_server_ciphers on;
        location / { return 200 'VPCSentry weak TLS endpoint\n'; }
    }
    server {
        listen 8080;
        # INTENTIONAL: /admin has no auth; /admin/purge-cache mutates state.
        location /admin {
            default_type application/json;
            return 200 '{"authentication":"none","record_count":25,"api_key":"AKIA-VPCSENTRY-LAB-ONLY"}';
        }
        location / { return 200 'VPCSentry intranet\n'; }
    }
    NGINX

    # INTENTIONAL: SELinux permissive and firewall fully open on lab ports.
    setenforce 0 || true
    systemctl enable --now nginx
    firewall-cmd --permanent --add-port=8080/tcp || true
    firewall-cmd --permanent --add-port=8443/tcp || true
    firewall-cmd --reload || true
  EOF

  user_data_replace_on_change = true

  tags = {
    Name        = "${var.project}-weak-target"
    Intentional = "weak-tls,unauthenticated-admin,open-ssh"
  }
}
