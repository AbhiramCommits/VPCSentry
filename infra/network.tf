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

# Single public subnet. The security group limits who can reach the server.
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
# The ports of the vulnerable server. In the assessment this group stands for a
# common mistake, 0.0.0.0/0. A real deployment is a vulnerable machine on the
# internet, so only allowed_cidr (your own address) can reach it.
# ---------------------------------------------------------------------------
resource "aws_security_group" "weak_target" {
  name        = "${var.project}-weak-target-sg"
  description = "Vulnerable lab server, reachable from one address only"
  vpc_id      = aws_vpc.lab.id

  dynamic "ingress" {
    for_each = {
      22   = "SSH"
      8080 = "Admin API without a login"
      8443 = "Weak TLS (1.0/1.1, RC4, 3DES)"
    }
    content {
      description = ingress.value
      from_port   = ingress.key
      to_port     = ingress.key
      protocol    = "tcp"
      cidr_blocks = [var.allowed_cidr]
    }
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
    Intentional = "vulnerable-services"
  }
}
