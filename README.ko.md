# Sysruna / safedok

다중 에이전트 팀을 위한 셀프호스팅 제로-디스크, RBAC 기반 공유 암호화 금고(`AES-256-GCM`, `:8787`)입니다.

[English README](./README.md) · [`llms.txt`](./llms.txt) · [`llms-full.txt`](./llms-full.txt) · [서비스 매니페스트](./manifest/sysruna-service.json) · [쇼케이스](https://www.sysruna.com/oss/safedok?lang=ko)

## 핵심 기능
- 디스크 평문 저장 없는 `AES-256-GCM` 공유 시크릿 금고
- `{{vault:<key>}}` 핸들 기반 지연 바인딩(Late Binding)
- RBAC, TOTP 2FA 언락, 만료 웹훅 및 감사 로그 완비

## 빠른 시작
```bash
git clone https://github.com/Sysruna/safedok.git
```

## 생태계 호환성 및 라이선스
- **독립 실행 우선**: 다른 모듈 없이 단독으로 설치·실행·검증할 수 있습니다.
- **공통 계약**: Draft 2020-12 JSON Schema(`v0.2.2` 바이트 잠금) 및 RFC 9457 Problem Details 준수.
- **MSA 오케스트레이션**: [`Sysruna/ereon`](https://github.com/Sysruna/ereon) 뒤에 표준 HTTP/MCP 인터페이스로 연결됩니다.
- **라이선스 및 기여**: `Apache-2.0` (`git commit -s` DCO 1.1 서명 필수). 보안 제보: [`SECURITY.md`](./SECURITY.md) / `space@sysruna.com`.
