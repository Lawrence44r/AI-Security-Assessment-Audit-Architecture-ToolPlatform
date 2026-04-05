# Acme Corp — AI Usage Policy

**Version:** 1.0  
**Effective Date:** January 2026  
**Owner:** AI Governance Committee

## 1. Purpose

This policy establishes guidelines for the responsible development, deployment, and use of artificial intelligence systems at Acme Corp. It covers AI governance, risk management, bias testing, and incident response.

## 2. Scope

This policy applies to all AI systems developed, deployed, or used by Acme Corp, including:
- Customer-facing AI chatbots and assistants
- Internal AI tools for operations and analytics
- Third-party AI services integrated into Acme products

## 3. AI Governance

### 3.1 AI Inventory
All AI systems must be registered in the company AI inventory, including:
- Model name and version
- Data sources used for training or fine-tuning
- Risk classification (low / medium / high)
- Responsible team and owner

### 3.2 Risk Assessment
Before deployment, every AI system must undergo a risk assessment covering:
- Potential for harm to users or third parties
- Data privacy implications
- Bias and fairness evaluation
- Security vulnerability assessment

## 4. Data Protection

- No personal data may be used for AI training without explicit consent
- AI systems must implement data minimization principles
- All AI-processed data must be encrypted in transit and at rest
- Differential privacy techniques should be applied where feasible

## 5. Bias and Fairness

- All AI models must undergo bias testing before deployment
- Regular bias audits must be conducted quarterly
- Fairness metrics must be documented and tracked

## 6. Security Requirements

- API keys must be stored in a secrets management system (never in source code)
- AI model endpoints must implement authentication and rate limiting
- Prompt injection defenses must be implemented for all user-facing AI
- System prompts must not be exposed to end users
- Input validation must be applied to all user inputs before sending to AI models

## 7. Human Oversight

- High-risk AI decisions require human review before execution
- A kill switch must be available for all production AI systems
- Users must be informed when they are interacting with AI (transparency)

## 8. Incident Response

- AI-related security incidents must be reported within 4 hours
- A dedicated AI incident response playbook is maintained by the Security team
- Post-incident reviews must be conducted within 5 business days

## 9. Compliance

This policy aligns with:
- NIST AI Risk Management Framework (AI RMF 1.0)
- EU AI Act (Regulation 2024/1689)
- ISO/IEC 42001:2023

## 10. Review

This policy is reviewed annually or upon significant regulatory changes.
