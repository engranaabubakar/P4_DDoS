"""5GDAD CNN (paper Table I): 3 conv (32/64/128, 3x3, ReLU), 2 max-pool (2x2), FC 128 -> FC 64 -> 1 (sigmoid).

Input: one sample = n packets x F features (Algorithm 2), as a single-channel n x F image.
"""
import torch
from torch import nn


class CNN5GDAD(nn.Module):
    def __init__(self, n=16, f=16):
        super().__init__()
        self.features = nn.Sequential(
            nn.Conv2d(1, 32, 3, padding=1), nn.ReLU(), nn.MaxPool2d(2),
            nn.Conv2d(32, 64, 3, padding=1), nn.ReLU(), nn.MaxPool2d(2),
            nn.Conv2d(64, 128, 3, padding=1), nn.ReLU(),
        )
        self.head = nn.Sequential(
            nn.Flatten(),
            nn.Linear(128 * (n // 4) * (f // 4), 128), nn.ReLU(),
            nn.Linear(128, 64), nn.ReLU(),
            nn.Linear(64, 1),
        )

    def forward(self, x):                       # x: [B, n, F]
        return self.head(self.features(x.unsqueeze(1))).squeeze(1)   # logits; sigmoid applied by the caller/loss

    @torch.no_grad()
    def predict_proba(self, x):
        return torch.sigmoid(self.forward(x))
