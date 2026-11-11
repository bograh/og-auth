output "cluster_name" {
  description = "EKS cluster: aws eks update-kubeconfig --name <this>."
  value       = module.eks.cluster_name
}

output "database_endpoint" {
  description = "RDS endpoint (private)."
  value       = aws_db_instance.postgres.address
}

output "redis_endpoint" {
  description = "ElastiCache primary endpoint (private)."
  value       = aws_elasticache_replication_group.redis.primary_endpoint_address
}
