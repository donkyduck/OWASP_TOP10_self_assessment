resource "aws_s3_bucket" "evidence" {
  bucket = "skillmap-p5-evidence"
}
resource "aws_s3_bucket_acl" "evidence" {
  bucket = aws_s3_bucket.evidence.id
  acl    = "public-read"
}
resource "aws_security_group" "aurora" {
  name = "aurora"
  ingress {
    from_port   = 5432
    to_port     = 5432
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}
resource "aws_db_instance" "learner" {
  engine              = "postgres"
  instance_class      = "db.t3.medium"
  storage_encrypted   = false
  publicly_accessible = true
  username            = "admin"
  password            = "Passw0rd123!"
}
