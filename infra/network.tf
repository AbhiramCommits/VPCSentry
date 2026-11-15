data "aws_caller_identity" "current" {}

data "aws_availability_zones" "available" {
  state = "available"
}

# Amazon Linux 2023 is the baseline image for the weak workload EC2 instance.
data "aws_ami" "al2023" {
  most_recent = true
  owners      = ["amazon"]

  filter {
    name   = "name"
    values = ["al2023-ami-2023.*-x86_64"]
  }

  filter {
    name   = "virtualization-type"
    values = ["hvm"]
  }
}

resource "aws_vpc" "lab" {
  cidr_block           = var.vpc_cidr
  enable_dns_support   = true
  enable_dns_hostnames = true

  tags = { Name = "${var.project}-lab-vpc" }
}

resource "aws_internet_gateway" "lab" {
  vpc_id = aws_vpc.lab.id

  tags = { Name = "${var.project}-igw" }
}

# Single public subnet. The workload is reachable from the internet by design
# so that the exposure mirrors a real, badly-deployed assessment target.
resource "aws_subnet" "public" {
  vpc_id                  = aws_vpc.lab.id
  cidr_block              = var.public_subnet_cidr
  availability_zone       = data.aws_availability_zones.available.names[0]
  map_public_ip_on_launch = true

  tags = { Name = "${var.project}-public-subnet" }
}

resource "aws_route_table" "public" {
  vpc_id = aws_vpc.lab.id

  route {
    cidr_block = "0.0.0.0/0"
    gateway_id = aws_internet_gateway.lab.id
  }

  tags = { Name = "${var.project}-public-rt" }
}

resource "aws_route_table_association" "public" {
  subnet_id      = aws_subnet.public.id
  route_table_id = aws_route_table.public.id
}

# ---------------------------------------------------------------------------
# INTENTIONALLY OVER-PERMISSIVE SECURITY GROUP
#
# Every rule below is an intentional misconfiguration used by the assessment.
# In production these ports would be reachable only through a load balancer,
# a bastion, or a VPN, and 8080 (the unauthenticated admin API) would not be
# internet-facing at all.
# ---------------------------------------------------------------------------
resource "aws_security_group" "weak_target" {
  name        = "${var.project}-weak-target-sg"
  description = "INTENTIONALLY OPEN lab security group - do not use in production"
  vpc_id      = aws_vpc.lab.id

  # MISCONFIG: SSH (22) exposed to the entire internet invites credential
  # brute force and lets scanners fingerprint the host.
  ingress {
    description = "MISCONFIG: SSH open to the world"
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }

  # MISCONFIG: unauthenticated admin API published to the internet.
  ingress {
    description = "MISCONFIG: unauthenticated admin API open to the world"
    from_port   = 8080
    to_port     = 8080
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }

  # MISCONFIG: weak legacy TLS endpoint exposed to the internet.
  ingress {
    description = "MISCONFIG: weak TLS (TLSv1.0/1.1, RC4/3DES) open to the world"
    from_port   = 8443
    to_port     = 8443
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }

  egress {
    description = "Lab egress for package installation"
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }

  tags = {
    Name        = "${var.project}-weak-target-sg"
    Intentional = "open-security-group"
  }
}
