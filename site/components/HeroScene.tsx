'use client'
import { Canvas, useFrame, useThree } from '@react-three/fiber'
import { useMemo, useRef } from 'react'
import * as THREE from 'three'

type Mode = 'surface' | 'attack' | 'proof'
const COUNT = 9

function ShieldWorld({ mode, reducedMotion }: { mode: Mode; reducedMotion: boolean }) {
  const root = useRef<THREE.Group>(null!)
  const shield = useRef<THREE.Mesh>(null!)
  const shell = useRef<THREE.Mesh>(null!)
  const nodes = useRef<THREE.Group>(null!)
  const packet = useRef<THREE.Mesh>(null!)
  const proof = useRef<THREE.Group>(null!)
  const { pointer } = useThree()
  const points = useMemo(() => Array.from({ length: COUNT }, (_, i) => {
    const a = i / COUNT * Math.PI * 2
    const y = Math.sin(a * 2) * 0.42 + Math.cos(a * 3) * 0.12
    return new THREE.Vector3(Math.cos(a) * 2.65, y, Math.sin(a) * 2.1)
  }), [])
  const edgeGeometry = useMemo(() => {
    const positions = points.flatMap(p => [p.x, p.y, p.z, 0, 0, 0])
    const geometry = new THREE.BufferGeometry()
    geometry.setAttribute('position', new THREE.Float32BufferAttribute(positions, 3))
    return geometry
  }, [points])
  const stars = useMemo(() => {
    const positions: number[] = []
    for (let i = 0; i < 360; i++) {
      const a = i * 2.399963, r = 4.1 + (i % 31) * 0.11, h = ((i * 17) % 31 - 15) / 10
      positions.push(Math.cos(a) * r, h, Math.sin(a) * r)
    }
    const geometry = new THREE.BufferGeometry()
    geometry.setAttribute('position', new THREE.Float32BufferAttribute(positions, 3))
    return geometry
  }, [])
  const shape = useMemo(() => {
    const s = new THREE.Shape()
    s.moveTo(0, 1.15); s.lineTo(.76, .78); s.lineTo(.66, -.2); s.quadraticCurveTo(.5, -.84, 0, -1.05)
    s.quadraticCurveTo(-.5, -.84, -.66, -.2); s.lineTo(-.76, .78); s.closePath()
    return new THREE.ExtrudeGeometry(s, { depth: .18, bevelEnabled: true, bevelSegments: 3, steps: 1, bevelSize: .08, bevelThickness: .08 })
  }, [])
  const packetFrom = useMemo(() => points[2].clone(), [points])
  const packetTo = useMemo(() => new THREE.Vector3(0, 0, 0), [])
  const safeGlow = useMemo(() => new THREE.Color('#087e70'), [])
  const attackGlow = useMemo(() => new THREE.Color('#e5684e'), [])
  const proofTarget = mode === 'proof' ? 1 : 0
  const attackTarget = mode === 'attack' ? 1 : 0

  useFrame((state, dt) => {
    if (reducedMotion) {
      const staticMaterial = shell.current.material as THREE.MeshStandardMaterial
      staticMaterial.emissive.copy(attackTarget ? attackGlow : safeGlow)
      staticMaterial.emissiveIntensity = attackTarget ? .72 : .34
      proof.current.scale.setScalar(proofTarget ? 1 : .001)
      packet.current.visible = mode === 'attack'
      packet.current.position.lerpVectors(packetFrom, packetTo, .5)
      return
    }
    const t = state.clock.elapsedTime
    root.current.rotation.y += dt * .12
    root.current.rotation.x = THREE.MathUtils.damp(root.current.rotation.x, pointer.y * -.08, 3, dt)
    root.current.rotation.z = THREE.MathUtils.damp(root.current.rotation.z, pointer.x * .1, 3, dt)
    shield.current.rotation.y = Math.sin(t * .35) * .07
    shell.current.rotation.y -= dt * .08
    shell.current.rotation.x = Math.cos(t * .25) * .06
    const attack = Number(shell.current.userData.attack ?? 0)
    const nextAttack = THREE.MathUtils.damp(attack, attackTarget, 4, dt)
    shell.current.userData.attack = nextAttack
    const material = shell.current.material as THREE.MeshStandardMaterial
    material.emissive.lerpColors(safeGlow, attackGlow, nextAttack)
    material.emissiveIntensity = .34 + Math.sin(t * 1.7) * .06 + nextAttack * .38
    const proofScale = Number(proof.current.userData.scale ?? 0)
    const nextProof = THREE.MathUtils.damp(proofScale, proofTarget, 4, dt)
    proof.current.userData.scale = nextProof
    proof.current.scale.setScalar(Math.max(.001, nextProof))
    proof.current.rotation.y -= dt * .3
    proof.current.rotation.z = Math.sin(t * .28) * .08
    nodes.current.children.forEach((node, i) => {
      const mesh = node as THREE.Mesh
      const material = mesh.material as THREE.MeshStandardMaterial
      const stateScale = mode === 'proof' ? .45 : 1
      mesh.scale.setScalar(stateScale * (.94 + Math.sin(t * 1.8 + i) * .08))
      material.emissiveIntensity = .22 + Math.sin(t * 1.2 + i * .8) * .08
    })
    packet.current.visible = mode === 'attack'
    if (mode === 'attack') {
      const flight = (t * .44) % 1
      packet.current.position.lerpVectors(packetFrom, packetTo, flight)
      packet.current.position.y += Math.sin(flight * Math.PI) * .35
      packet.current.rotation.x += dt * 4
      packet.current.rotation.y += dt * 3
    }
  })

  return <>
    <ambientLight intensity={1.6} />
    <directionalLight position={[4, 6, 5]} intensity={3.2} color="#f4f0d8" />
    <pointLight position={[-4, 2, -3]} intensity={34} color="#4fbe93" />
    <pointLight position={[3, -2, 3]} intensity={20} color="#c2df72" />
    <points geometry={stars}><pointsMaterial color="#80b994" size={.022} transparent opacity={.32} sizeAttenuation /></points>
    <group ref={root}>
      <lineSegments geometry={edgeGeometry}><lineBasicMaterial color="#4f9980" transparent opacity={.28} /></lineSegments>
      <group ref={nodes}>
        {points.map((p, i) => <mesh key={i} position={p}><icosahedronGeometry args={[i === 2 ? .16 : .11, 1]} /><meshStandardMaterial color={i === 2 ? '#f18a62' : '#b9df90'} emissive={i === 2 ? '#d65f47' : '#27896f'} emissiveIntensity={.25} roughness={.31} metalness={.18} /></mesh>)}
      </group>
      <group>
        <mesh rotation={[.55, 0, -.25]}><torusGeometry args={[1.72, .018, 10, 160]} /><meshBasicMaterial color="#d6eaa8" transparent opacity={.65} /></mesh>
        <mesh rotation={[1.1, .25, .68]}><torusGeometry args={[2.03, .012, 8, 160]} /><meshBasicMaterial color="#75c8a0" transparent opacity={.36} /></mesh>
        <mesh rotation={[.1, .5, 1.15]}><torusGeometry args={[2.28, .009, 8, 160]} /><meshBasicMaterial color="#83bba0" transparent opacity={.25} /></mesh>
      </group>
      <mesh ref={shell} scale={1.38}><icosahedronGeometry args={[1, 2]} /><meshStandardMaterial color="#183d35" emissive="#087e70" emissiveIntensity={.35} roughness={.27} metalness={.35} wireframe transparent opacity={.5} /></mesh>
      <mesh ref={shield} geometry={shape} position={[0, 0, .22]} rotation={[0, 0, 0]}>
        <meshStandardMaterial color="#d1e8ba" emissive="#13866d" emissiveIntensity={.5} roughness={.2} metalness={.25} side={THREE.DoubleSide} />
      </mesh>
      <mesh position={[0, -.12, .55]}><torusGeometry args={[.32, .027, 12, 80]} /><meshStandardMaterial color="#eaf4d5" emissive="#63c89a" emissiveIntensity={.85} metalness={.35} roughness={.2} /></mesh>
      <mesh ref={packet} visible={false}><octahedronGeometry args={[.14, 1]} /><meshStandardMaterial color="#ff9a68" emissive="#f0614b" emissiveIntensity={1.2} /></mesh>
      <group ref={proof}>
        <mesh><torusGeometry args={[1.68, .06, 12, 128]} /><meshStandardMaterial color="#c5ea79" emissive="#7fc66e" emissiveIntensity={.9} metalness={.3} roughness={.2} /></mesh>
        <mesh><torusGeometry args={[1.95, .014, 8, 128]} /><meshBasicMaterial color="#f2efcf" transparent opacity={.56} /></mesh>
      </group>
    </group>
  </>
}

export default function HeroScene({ mode, reducedMotion }: { mode: Mode; reducedMotion: boolean }) {
  return <Canvas dpr={[1, 1.5]} camera={{ position: [0, 0, 8.8], fov: 38 }} gl={{ antialias: true, alpha: true, powerPreference: 'high-performance' }} aria-hidden="true">
    <ShieldWorld mode={mode} reducedMotion={reducedMotion} />
  </Canvas>
}
