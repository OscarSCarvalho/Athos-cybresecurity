provider "aws" {
  region = "us-east-1"
}

resource "aws_s3_bucket" "dados" {
  bucket = "athos-lab-dados"
}

resource "aws_s3_bucket_public_access_block" "dados" {
  bucket                  = aws_s3_bucket.dados.id
  block_public_acls       = false
  block_public_policy     = false
  ignore_public_acls      = false
  restrict_public_buckets = false
}

resource "aws_security_group" "web" {
  name        = "athos-lab-web"
  description = "Laboratorio"

  ingress {
    description = "SSH aberto"
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }

  egress {
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }
}

resource "aws_db_instance" "banco" {
  identifier          = "athos-lab-banco"
  engine              = "postgres"
  instance_class      = "db.t3.micro"
  allocated_storage   = 20
  username            = "admin_lab"
  password            = "lab-senha-falsa-0003"
  publicly_accessible = true
  storage_encrypted   = false
  skip_final_snapshot = true
}
