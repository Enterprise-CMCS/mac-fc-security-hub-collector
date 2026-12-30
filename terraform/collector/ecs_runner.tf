locals {
  app_name            = "security-hub"
  environment         = "dev"
  task_name           = "scheduled-collector"
  collector_role_path = "delegatedadmin/developer/ct-cmcs-mac-fc-cost-usage-role"

  crowdstrike_falcon_volume_name = "crowdstrike-falcon-volume"
  crowdstrike_falcon_init_name   = "crowdstrike-falcon-init-container"
}

data "aws_region" "current" {}

data "aws_iam_policy_document" "task_trust" {
  statement {
    actions = ["sts:AssumeRole"]

    principals {
      type        = "Service"
      identifiers = ["ecs-tasks.amazonaws.com"]
    }
  }
}

data "aws_iam_policy_document" "schedule_target_trust" {
  statement {
    actions = ["sts:AssumeRole"]

    principals {
      type        = "Service"
      identifiers = ["events.amazonaws.com"]
    }
  }
}

# SG - ECS

resource "aws_security_group" "task" {
  name        = "ecs-${local.app_name}-${local.environment}"
  description = "${local.app_name}-${local.environment} container security group"
  vpc_id      = "vpc-07f4de56f6970729d"

  tags = {
    Name        = "ecs-${local.app_name}-${local.environment}"
    Environment = local.environment
    Automation  = "Terraform"
  }
}

resource "aws_security_group_rule" "app_ecs_allow_outbound" {
  description       = "Allow all outbound"
  security_group_id = aws_security_group.task.id

  type        = "egress"
  from_port   = 0
  to_port     = 0
  protocol    = "-1"
  cidr_blocks = ["0.0.0.0/0"]
}

## ECS schedule task

# Allows CloudWatch Rule to run ECS Task

data "aws_iam_policy_document" "schedule_target" {
  statement {
    actions = ["iam:PassRole"]
    resources = [
      aws_iam_role.task.arn,
      aws_iam_role.task_execution.arn
    ]
    condition {
      test     = "StringEquals"
      variable = "iam:PassedToService"
      values   = ["ecs-tasks.amazonaws.com"]
    }
  }

  statement {
    actions = ["ecs:RunTask"]
    resources = [
      "${aws_ecs_task_definition.task.arn_without_revision}:*",
      aws_ecs_task_definition.task.arn_without_revision,
    ]
    condition {
      test     = "ArnLike"
      variable = "ecs:cluster"
      values   = [aws_ecs_cluster.security_hub_collector_runner.arn]
    }
  }
}

resource "aws_iam_role" "schedule_target" {
  name               = "cw-target-role-${local.app_name}-${local.environment}-${local.task_name}"
  description        = "Role allowing CloudWatch Events to run the task"
  assume_role_policy = data.aws_iam_policy_document.schedule_target_trust.json
  path               = "/delegatedadmin/developer/"
}

resource "aws_iam_role_policy" "schedule_target" {
  name   = "${aws_iam_role.schedule_target.name}-policy"
  role   = aws_iam_role.schedule_target.name
  policy = data.aws_iam_policy_document.schedule_target.json
}

# Task role
resource "aws_iam_role" "task" {
  name               = "ecs-task-role-${local.app_name}-${local.environment}-${local.task_name}"
  description        = "Role allowing container definition to execute"
  assume_role_policy = data.aws_iam_policy_document.task_trust.json
  path               = "/delegatedadmin/developer/"
}

resource "aws_iam_role_policy_attachment" "read_only_everything" {
  policy_arn = "arn:aws:iam::aws:policy/ReadOnlyAccess"
  role       = aws_iam_role.task.name
}

data "aws_iam_policy_document" "assume_role" {
  statement {
    actions   = ["sts:AssumeRole"]
    resources = ["arn:aws:iam::*:role/${local.collector_role_path}"]
  }
}

resource "aws_iam_policy" "assume_role" {
  name   = "assume-role-${local.app_name}-${local.environment}-${local.task_name}"
  path   = "/delegatedadmin/developer/"
  policy = data.aws_iam_policy_document.assume_role.json
}

resource "aws_iam_role_policy_attachment" "assume_role" {
  role       = aws_iam_role.task.name
  policy_arn = aws_iam_policy.assume_role.arn
}

resource "aws_iam_policy" "s3" {
  name   = "s3-${local.app_name}-${local.environment}-${local.task_name}"
  path   = "/delegatedadmin/developer/"
  policy = data.aws_iam_policy_document.s3.json
}

data "aws_iam_policy_document" "s3" {
  statement {
    sid = "CollectorResultsS3Access"
    resources = [
      aws_s3_bucket.security_hub_collector.arn,
      "${aws_s3_bucket.security_hub_collector.arn}/*"
    ]
    actions = [
      "s3:GetBucketLocation",
      "s3:PutObject"
    ]
  }
}

resource "aws_iam_role_policy_attachment" "task_s3" {
  role       = aws_iam_role.task.name
  policy_arn = aws_iam_policy.s3.arn
}

# Task execution role
resource "aws_iam_role" "task_execution" {
  name               = "ecs-task-exec-role-${local.app_name}-${local.environment}-${local.task_name}"
  description        = "Role allowing ECS tasks to execute"
  assume_role_policy = data.aws_iam_policy_document.task_trust.json
  path               = "/delegatedadmin/developer/"
}

resource "aws_iam_role_policy" "task_execution" {
  name   = "${aws_iam_role.task_execution.name}-policy"
  role   = aws_iam_role.task_execution.name
  policy = data.aws_iam_policy_document.task_execution.json
}

data "aws_iam_policy_document" "task_execution" {
  statement {
    actions = [
      "logs:CreateLogStream",
      "logs:PutLogEvents",
    ]

    resources = ["${aws_cloudwatch_log_group.aws-scanner-inspec.arn}:*"]
  }

  statement {
    actions = [
      "ecr:GetAuthorizationToken",
    ]

    resources = ["*"]
  }

  statement {
    actions = [
      "ecr:BatchCheckLayerAvailability",
      "ecr:GetDownloadUrlForLayer",
      "ecr:BatchGetImage",
    ]

    resources = [
      "arn:aws:ecr:us-east-1:037370603820:repository/security-hub-collector",
      "arn:aws:ecr:us-east-1:715164667333:repository/crowdstrike-falcon-container",
    ]
  }

  statement {
    actions = ["ssm:GetParameters"]
    resources = [
      aws_ssm_parameter.teams_api_key.arn,
      aws_ssm_parameter.crowdstrike_falcon_options.arn,
    ]
  }
}

#
# CloudWatch
#

resource "aws_cloudwatch_event_rule" "run_command" {
  name                = "${local.task_name}-${local.environment}"
  description         = "Scheduled task for ${local.task_name} in ${local.environment}"
  schedule_expression = "cron(35 * ? * * *)"
  state               = "ENABLED" #Set to DISABLED to stop scheduled execution
}

resource "aws_cloudwatch_event_target" "ecs_scheduled_task" {
  target_id = "run-scheduled-task-${local.task_name}-${local.environment}"
  arn       = aws_ecs_cluster.security_hub_collector_runner.arn
  rule      = aws_cloudwatch_event_rule.run_command.name
  role_arn  = aws_iam_role.schedule_target.arn

  ecs_target {
    launch_type = "FARGATE"
    task_count  = 1

    task_definition_arn = aws_ecs_task_definition.task.arn

    network_configuration {
      subnets          = ["subnet-06bbdc0b680091dd1", "subnet-02d08271e8ac413b0"]
      security_groups  = [aws_security_group.task.id]
      assign_public_ip = true
    }
  }
}

# ECS task details

resource "aws_ecs_task_definition" "task" {
  family        = "${local.app_name}-${local.environment}-${local.task_name}"
  network_mode  = "awsvpc"
  task_role_arn = aws_iam_role.task.arn

  requires_compatibilities = ["FARGATE"]
  cpu                      = 256
  memory                   = 1024
  execution_role_arn       = aws_iam_role.task_execution.arn

  volume {
    name = local.crowdstrike_falcon_volume_name
  }

  container_definitions = jsonencode([{
    name   = "${local.app_name}-${local.environment}-${local.task_name}"
    image  = "037370603820.dkr.ecr.us-east-1.amazonaws.com/security-hub-collector:8d8ff5b"
    cpu    = 256
    memory = 1024
    environment = [
      {
        name  = "S3_BUCKET"
        value = aws_s3_bucket.security_hub_collector.bucket
      },
      {
        name  = "S3_KEY"
        value = ""
      },
      {
        name  = "BASE64_TEAM_MAP"
        value = ""
      },
      {
        name  = "TEAMS_API_BASE_URL"
        value = "https://vshjmodi2c.execute-api.us-east-1.amazonaws.com/teams-api-prod"
      },
      {
        name  = "COLLECTOR_ROLE_PATH"
        value = local.collector_role_path
      },
      {
        name  = "FALCONCTL_OPT_TAGS"
        value = "securityhubcollector,${local.environment},${aws_ecs_cluster.security_hub_collector_runner.name}"
      }
    ]
    secrets = [
      {
        name      = "TEAMS_API_KEY"
        valueFrom = aws_ssm_parameter.teams_api_key.name
      },
      {
        name      = "FALCONCTL_OPTS"
        valueFrom = aws_ssm_parameter.crowdstrike_falcon_options.name
      }
    ]
    logConfiguration = {
      logDriver = "awslogs"
      options = {
        awslogs-group         = aws_cloudwatch_log_group.aws-scanner-inspec.name
        awslogs-region        = data.aws_region.current.region
        awslogs-stream-prefix = local.app_name
      }
    }
    entryPoint = [
      "/tmp/CrowdStrike/rootfs/lib64/ld-linux-x86-64.so.2",
      "--library-path",
      "/tmp/CrowdStrike/rootfs/lib64",
      "/tmp/CrowdStrike/rootfs/bin/bash",
      "/tmp/CrowdStrike/rootfs/entrypoint-ecs.sh",
      "/bin/security-hub-collector",
    ]
    dependsOn = [{
      containerName = local.crowdstrike_falcon_init_name
      condition     = "COMPLETE"
    }]
    mountPoints = [{
      sourceVolume  = local.crowdstrike_falcon_volume_name
      containerPath = "/tmp/CrowdStrike"
      readOnly      = true
    }]
    linuxParameters = {
      capabilities = {
        add  = ["SYS_PTRACE"]
        drop = []
      }
    }
    }, {
    name                   = local.crowdstrike_falcon_init_name
    image                  = "715164667333.dkr.ecr.us-east-1.amazonaws.com/crowdstrike-falcon-container:8.13.0-8303"
    essential              = false
    user                   = "0:0"
    readonlyRootFilesystem = true
    entryPoint = [
      "/bin/bash",
      "-c",
      "chmod u+rwx /tmp/CrowdStrike && mkdir -p /tmp/CrowdStrike/rootfs/lib && cp -r /bin /etc /lib64 /usr /entrypoint-ecs.sh /tmp/CrowdStrike/rootfs && chmod -R a=rX /tmp/CrowdStrike",
    ]
    mountPoints = [{
      sourceVolume  = local.crowdstrike_falcon_volume_name
      containerPath = "/tmp/CrowdStrike"
      readOnly      = false
    }]
    logConfiguration = {
      logDriver = "awslogs"
      options = {
        awslogs-group         = aws_cloudwatch_log_group.aws-scanner-inspec.name
        awslogs-region        = data.aws_region.current.region
        awslogs-stream-prefix = "crowdstrike"
      }
    }
  }])
}
