data "aws_availability_zones" "available" {
  state = "available"
}

locals {
  name = "og-auth-${var.environment}"
  azs  = slice(data.aws_availability_zones.available.names, 0, 3)
}

module "vpc" {
  source  = "terraform-aws-modules/vpc/aws"
  version = "6.7.3"

  name = local.name
  cidr = "10.40.0.0/16"
  azs  = local.azs

  private_subnets  = ["10.40.0.0/19", "10.40.32.0/19", "10.40.64.0/19"]
  public_subnets   = ["10.40.96.0/22", "10.40.100.0/22", "10.40.104.0/22"]
  database_subnets = ["10.40.112.0/24", "10.40.113.0/24", "10.40.114.0/24"]

  enable_nat_gateway = true
  single_nat_gateway = false

  create_database_subnet_group = true

  public_subnet_tags  = { "kubernetes.io/role/elb" = "1" }
  private_subnet_tags = { "kubernetes.io/role/internal-elb" = "1" }
}

module "eks" {
  source  = "terraform-aws-modules/eks/aws"
  version = "21.29.0"

  name               = local.name
  kubernetes_version = var.kubernetes_version
  vpc_id             = module.vpc.vpc_id
  subnet_ids         = module.vpc.private_subnets

  endpoint_public_access                   = true
  enable_cluster_creator_admin_permissions = true

  addons = {
    coredns    = {}
    kube-proxy = {}
    vpc-cni    = { before_compute = true }
  }

  eks_managed_node_groups = {
    default = {
      ami_type       = "AL2023_ARM_64_STANDARD"
      instance_types = var.node_instance_types
      min_size       = 2
      max_size       = 6
      desired_size   = 3
    }
  }
}
