terraform {
  required_version = ">= 1.5"
  required_providers {
    google = {
      source  = "hashicorp/google"
      version = "~> 5.0"
    }
  }
}

variable "project" {
  type = string
}

variable "region" {
  type    = string
  default = "us-east1"
}

variable "zone" {
  type    = string
  default = "us-east1-b"
}

variable "n" {
  type    = number
  default = 7
  validation {
    condition     = floor(var.n) == var.n && var.n >= 2 && var.n <= 200
    error_message = "n must be an integer between 2 and 200."
  }
}

provider "google" {
  project = var.project
  region  = var.region
  zone    = var.zone
}

resource "google_compute_network" "vpc" {
  name                    = "cbrb-vpc"
  auto_create_subnetworks = false
}

resource "google_compute_subnetwork" "nodes" {
  name          = "cbrb-nodes"
  network       = google_compute_network.vpc.id
  region        = var.region
  ip_cidr_range = "10.42.0.0/24"
}

resource "google_compute_firewall" "allow_protocol" {
  name          = "cbrb-allow-protocol"
  network       = google_compute_network.vpc.name
  source_ranges = [google_compute_subnetwork.nodes.ip_cidr_range]
  target_tags   = ["cbrb"]
  allow {
    protocol = "tcp"
    ports    = ["18080", "19000"]
  }
}

resource "google_compute_firewall" "allow_iap_ssh" {
  name          = "cbrb-allow-iap-ssh"
  network       = google_compute_network.vpc.name
  source_ranges = ["35.235.240.0/20"]
  target_tags   = ["cbrb"]
  allow {
    protocol = "tcp"
    ports    = ["22"]
  }
}

resource "google_compute_instance" "node" {
  count        = var.n
  name         = "cbrb-node-${count.index}"
  machine_type = "c2-standard-4"
  zone         = var.zone
  tags         = ["cbrb"]

  boot_disk {
    initialize_params {
      image = "ubuntu-os-cloud/ubuntu-2404-lts-amd64"
    }
  }

  network_interface {
    subnetwork = google_compute_subnetwork.nodes.id
  }
}

output "deployment" {
  value = {
    project = var.project
    zone    = var.zone
    nodes = [for node in google_compute_instance.node : {
      name = node.name
      ip   = node.network_interface[0].network_ip
    }]
  }
}
