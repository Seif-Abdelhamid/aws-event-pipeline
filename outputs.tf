output "bucket" {
  value = aws_s3_bucket.uploads.bucket
}

output "queue_url" {
  value = aws_sqs_queue.events.id
}

output "dlq_url" {
  value = aws_sqs_queue.dlq.id
}

output "table" {
  value = aws_dynamodb_table.objects.name
}

output "function" {
  value = aws_lambda_function.indexer.function_name
}
